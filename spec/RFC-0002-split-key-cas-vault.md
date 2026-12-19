# RFC-0002: Split-Key Content-Addressed Vault (CAS) & Two-Binary Topology

- **Status:** Draft (Checkpoint 2 review)
- **Version:** `0.2.0`
- **Crates:** `tv-vault`, `tv-gateway`, `tv-cli`, `tv-daemon`
- **License:** Apache-2.0

## 1. Security Goal

Eliminate trust-by-policy alone between `raw/` archives and agent-accessible `sanitized/`/`distilled/` data. Even if `Agent Read Gateway`, an MCP server, or a self-hosted read-only `tracevaultd` instance is compromised, it **physically lacks the cryptographic key required to decrypt `raw/` objects**.

No custom cryptography is permitted. All encryption uses audited standard primitives (`age` X25519 / scrypt recipients or audited AEAD envelopes via the official Rust `age` crate) and `BLAKE3` for content addressing.

## 2. Cryptographic Key Separation (Split-Key Model)

Every vault maintains two independent key domains:

| Domain | Encrypts | Key Custody | Holders |
| :--- | :--- | :--- | :--- |
| **`raw` keypair** (`raw_recipient` / `raw_identity`) | `raw/*` client artifacts & raw manifest pointers | OS Keychain (`keyring`) / offline recovery backup / SSH or `age` identity | Local owner ingest & disaster-recovery restore **only** |
| **`sanitized` keypair** (`sanitized_recipient` / `sanitized_identity`) | `manifest.json`, `sanitized/events.jsonl`, `sanitized/blobs/*`, `distilled/card.json` | OS Keychain (`keyring`) or read-only server keyfile (`0600`) | Local CLI/TUI, `tv-gateway`, and `tracevaultd` HTTP MCP |

### Key Invariants
1. `tv-gateway` and `tracevaultd` receive **only** `SanitizedKeyRing` (never `RawKeyRing`). Attempting to decrypt a `raw` object fails cryptographically.
2. Secret material (`rclone.conf`, Keychain passwords, `age` private identities) is wrapped in `secrecy` (`ZeroizeOnDrop`), **never** logged, printed to `stdout`/`stderr`, serialized into `manifest.json`, or exposed to agent tools.
3. Local cache (`~/.local/share/tracevault/cache/` or `~/.local/share/case-vault/cache/`) stores only `sanitized/` and `distilled/` plaintext with `0700` directories and `0600` files, rejecting symlinks component-wise.

## 3. Content-Addressed Storage (CAS) Layout

Every backend (local filesystem/ZFS, SFTP, S3/R2/B2/MinIO/Garage, WebDAV, Google Drive) exposes the same key-value namespace via `opendal::Operator` wrapped with `RetryLayer` and `ConcurrencyLimitLayer`. For high-latency / quota-limited backends (such as Google Drive's ~1,000 req/100s quota), `tv-vault` also supports packed-revision bundles (`packs/<domain>/<case_id>_rev-<N>.tvpack.zst.age`) so a revision uploads in 2–3 HTTP requests while keeping the exact same split-key encryption and BLAKE3 verification invariants:

```text
<vault-root>/
├── vault.json                                   # Public vault metadata (format version, public recipients, hash alg)
├── objects/
│   ├── raw/<b3[0..2]>/<blake3>.zst.age          # zstd-compressed, encrypted with raw_recipient
│   └── sanitized/<b3[0..2]>/<blake3>.zst.age    # zstd-compressed, encrypted with sanitized_recipient
├── refs/
│   └── cases/<case_id>/rev-<N>.json.age         # Revision pointer (encrypted with sanitized_recipient)
└── proofs/
    └── <case_id>/rev-<N>.verify.json            # Optional scrub/verification audit records
```

### Object Framing & Integrity
1. Compute `plaintext_blake3 = blake3(plaintext_bytes)` (and `sha256` where needed for v0.1 interoperability).
2. Compress with `zstd` (deterministic level, bounded decompression cap on read to prevent zip-bomb OOM).
3. Encrypt with the domain's `age` recipient (`raw_recipient` for `objects/raw/...`, `sanitized_recipient` for `objects/sanitized/...`).
4. Write atomically (write temp + rename or single-PUT object store upload). CAS writes are naturally idempotent and deduplicated across revisions.

### O(1) Cache-Miss Read Path (`read_case`)
1. `tv-gateway` verifies `data_rights != client_nda` and `sensitivity != secret` on **both** `cases` and `revisions`.
2. Checks local LRU cache (`0700`/`0600`, symlink-free). On hit, verifies expected digest if applicable.
3. On miss, fetches **only the single target CAS object** `objects/sanitized/<prefix>/<blake3>.zst.age` via `SanitizedVaultReader::get_sanitized_object` in O(1) network round-trips (no full snapshot restore).
4. Decrypts with `SanitizedKeyRing`, decompresses with bounded `zstd`, verifies `blake3(plaintext) == expected_blake3` **before** atomically writing to cache, and wraps in `<untrusted_case_data>`.

## 4. Verification (`scrub` / Round-Trip) & Replication

- **Primary verification (`RestoredVerified`):** After uploading a revision's objects and ref, re-fetch every referenced object from the primary `VaultBackend`, decrypt, decompress, and assert 100% hash equality against `manifest.json`. Zero symlinks permitted on any local materialize/restore path.
- **Secondary replication (`ReplicatedSecondary`):** Replicate raw ciphertext objects (`objects/raw/...`, `objects/sanitized/...`, `refs/...`) directly to a second independent `VaultBackend` (e.g., own Linux NAS/ZFS <-> R2/B2/Google Drive) without needing the `raw` decryption key on the replication server, then verify ciphertext & ref digests.
- **Optional legacy/restic interop:** An optional `rustic_core` adapter behind a Cargo feature flag allows reading or migrating existing v0.1 `restic` repositories (`vault-restic`).

## 5. Storage-Agnostic `SanitizedVaultReader` & `VaultBackend` Traits

Defined in `tv-vault` (with `RawKeyRing` gated behind non-default Cargo feature `raw-custody`, never enabled by `tv-gateway` or `tv-daemon`):

- Read-only `SanitizedVaultReader` (used by `tv-gateway` & `tv-daemon`; cannot access `KeyDomain::Raw` or write):
  - `backend_id(&self) -> &str`
  - `get_sanitized_object(digest: &Blake3Digest) -> BoxFuture<Result<Bytes, VaultError>>`
  - `head_sanitized_object(digest: &Blake3Digest) -> BoxFuture<Result<Option<u64>, VaultError>>`
  - `get_ref(case_id: &CaseId, revision: RevisionNumber) -> BoxFuture<Result<Bytes, VaultError>>`
  - `list_refs(case_id: Option<&CaseId>) -> BoxFuture<Result<Vec<RefKey>, VaultError>>`
  - `get_vault_meta() -> BoxFuture<Result<VaultMeta, VaultError>>`
  - `health_check() -> BoxFuture<Result<BackendHealth, VaultError>>`
- Full `VaultBackend: SanitizedVaultReader` (used by `tv-cli` ingest, scrub, and replication):
  - `put_vault_meta(meta: &VaultMeta) -> BoxFuture<Result<(), VaultError>>`
  - `put_object(domain: KeyDomain, digest: &Blake3Digest, ciphertext: Bytes) -> BoxFuture<Result<(), VaultError>>`
  - `get_object(domain: KeyDomain, digest: &Blake3Digest) -> BoxFuture<Result<Bytes, VaultError>>`
  - `head_object(domain: KeyDomain, digest: &Blake3Digest) -> BoxFuture<Result<Option<u64>, VaultError>>`
  - `put_ref(case_id: &CaseId, revision: RevisionNumber, ciphertext: Bytes) -> BoxFuture<Result<(), VaultError>>`
  - `put_proof(case_id: &CaseId, revision: RevisionNumber, proof_json: Bytes) -> BoxFuture<Result<(), VaultError>>`

`OpenDalBackend` implements `VaultBackend` across `fs`, `sftp`, `s3` (AWS/R2/B2/MinIO/Garage), `webdav`, and `gdrive` with exponential backoff via `opendal::layers::RetryLayer`.

## 6. Two-Binary Topology

1. **`tracevault` (`tv-cli`):** Single static binary for developer laptops/workstations.
   - Zero-config local mode: discovers local clients read-only, indexes into local SQLite+FTS5, opens `ratatui` TUI immediately with zero cloud setup.
   - Full ingest/vault mode: collects sessions, encrypts split-key CAS objects, verifies round-trip, runs `doctor`, `gc --dry-run`, and local `stdio` MCP (`rmcp`).
2. **`tracevaultd` (`tv-daemon`):** Lightweight server daemon for self-hosted hardware (NVMe/ZFS/NAS).
   - Accepts authenticated CAS pushes (`objects/raw/*` stored opaque as ciphertext; server never receives `raw_identity`).
   - Replicates ciphertext to a secondary cloud backend (`ReplicatedSecondary`).
   - Serves read-only `rmcp` Streamable HTTP MCP using **only** `SanitizedKeyRing`.
