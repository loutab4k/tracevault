# Security

This policy explains how to report vulnerabilities in TraceVault and documents its exact cryptographic boundaries, release-isolation and attestation checks, local hardening invariants, and HTTP access rules.

## Reporting a vulnerability

Use the repository's **Security** tab and choose **Report a vulnerability** when GitHub private vulnerability reporting is enabled (see [GitHub's guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)). If that button is unavailable, open a minimal issue asking the maintainer for a private contact channel without posting exploit details publicly.

Include the version or commit, platform, affected command or HTTP route, expected vs. observed impact, and a minimal **synthetic** reproduction. Never attach real session transcripts, client databases, vault keys, bearer tokens, or identifiable local paths — even a redacted case can contain private context.

---

## Split-key custody

The [vault](crates/tv-vault/src/crypto.rs) encrypts payloads under two independent post-quantum `age::pq` identities ([age v1 hybrid ML-KEM-768 + X25519](https://age-encryption.org/v1)). The CLI stores key files under `<vault_home>/keys/`. Anyone who can read an identity file holds that domain's decryption capability.

| File | Decrypts | Where it belongs |
| :--- | :--- | :--- |
| `keys/raw.agekey` | Original unredacted `raw/*` artifacts | Trusted workstation and offline recovery backup **only** — never on a server |
| `keys/sanitized.agekey` | Redacted events, blobs, case cards, and encrypted revision manifests | Trusted workstation; optionally on a server that needs replication or HTTP MCP |
| `vault.meta.json` | Public recipients only (no private keys) | Stored alongside CAS objects; verifies distinct `raw` and `sanitized` recipients |

> [!NOTE]
> **Metadata visibility without keys:** An encrypted CAS still exposes domain names (`raw` / `sanitized`), plaintext BLAKE3 digests, ciphertext sizes, case IDs, revision numbers, and plaintext verification proofs. Identical objects share a digest, and a decrypted revision manifest reveals source paths and raw artifact digests. Treat the CAS store itself as sensitive even when keys are absent, and back up keys and `index.sqlite` independently — a [secondary CAS copy](docs/architecture.md#vault-layout) does not back up either.

The CLI verifies restored plaintext against the manifest on upload and scrub; an opaque HTTP receiver cannot validate raw plaintext on upload.

---

## Release isolation

The [`raw-custody` Cargo feature](crates/tv-vault/Cargo.toml) gates `RawKeyRing`, `AgeRawKeyRing`, and all raw encryption/decryption functions. Only [`tv-cli`](crates/tv-cli/Cargo.toml) enables it. [`tv-daemon`](crates/tv-daemon/Cargo.toml) must **never** compile with `raw-custody`, even when operators omit `raw.agekey` at runtime. CI and release builds also verify that `tv-daemon` never pulls in cloud or SSH transport crates (`russh`, `ssh-key`, `services-sftp`, `services-s3`, `aws-lc`).

> [!IMPORTANT]
> **Always build `tv-cli` and `tv-daemon` in separate Cargo invocations.** Cargo [unifies dependency features](https://doc.rust-lang.org/cargo/reference/resolver.html#features) across all selected workspace packages in a single build, which can link raw-key code into `tracevaultd`.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Before stripping, signing, or publishing binaries, verify the [per-package feature trees](CONTRIBUTING.md#verify-release-isolation) and inspect the unstripped `tracevaultd` artifact on a Unix host with `nm -C` and `strings` (using unstripped `tracevault` as the positive control). Any `strip` step must run **only after** `nm -C` verification succeeds:

```bash
(
  set -euo pipefail
  export LC_ALL=C
  nm -C target/release/tracevault | awk '/RawKeyRing/ { found = 1 } END { exit !found }'
  strings target/release/tracevault | awk '/raw\.agekey/ { found = 1 } END { exit !found }'
  nm -C target/release/tracevaultd | awk '
    /tv_daemon|tracevaultd/ { found = 1 }
    /RawKeyRing|raw\.agekey/ { bad = 1 }
    END { exit bad || !found }
  '
  strings target/release/tracevaultd | awk '/RawKeyRing|raw\.agekey/ { bad = 1 } END { exit bad || !NR }'
)
```

A missing symbol table, failed tool, or missing positive control makes the check inconclusive. Any matching symbol or string in `tracevaultd` blocks release. Note that `"raw_custody": false` on `GET /healthz` is a compile-time constant in the router and does **not** prove how a binary was built.

---

## Release attestation verification

The [release workflow](.github/workflows/release.yml) generates Sigstore-backed build-provenance attestations via `actions/attest-build-provenance` for every release archive (`*.tar.gz` and Windows `*.zip`), the CycloneDX SBOM (`tracevault-<tag>.cdx.json`), and the published `tracevaultd` GHCR container image, alongside `SHA256SUMS.txt`. On Windows release builds (`x86_64-pc-windows-msvc`), isolation is verified with `llvm-pdbutil` MSF PDB symbol dumps plus UTF-8 and UTF-16LE scans across both `.exe` and `.pdb` before packaging root-only `.zip` archives without `.pdb` files.

Verify a downloaded release archive before extracting or installing it:

```sh
gh attestation verify tracevault-<tag>-<target>.tar.gz --repo loutab4k/tracevault
sha256sum --check --ignore-missing SHA256SUMS.txt
```

Verify a published `tracevaultd` container image before deploying it:

```sh
gh attestation verify oci://ghcr.io/loutab4k/tracevaultd:<tag> --repo loutab4k/tracevault
```

---

## Local filesystem and SQLite hardening

Protect `<vault_home>` with OS account isolation and full-disk encryption. Unpurged `staging/` directories retain unredacted raw data after upload, and `index.sqlite`, `cache/`, dataset exports, and proposal drafts are local plaintext. Unix mode bits do not isolate processes running under the same user account.

| Surface | Enforcement in code |
| :--- | :--- |
| **Unified `LocalFsVault`** | [`LocalFsVault`](crates/tv-vault/src/local_fs.rs) and [`fs_guard.rs`](crates/tv-vault/src/fs_guard.rs) back both CLI local vaults and `tracevaultd`. They enforce `0700` on directories and `0600` on files **even on existing paths**, `fsync` staged files and parent directories on publish, reject symlinks and hard links (`nlink != 1`), and verify `(dev, ino)` identity before and after opening entries. |
| **Keys, staging & cache** | [Packager](crates/tv-adapters/src/packager.rs) and [cache](crates/tv-index/src/cache.rs) validate every path component below their root and reject symlinks. Key loaders verify a non-symlink parent directory, reject group/other access on Unix, cap key size at **64 KiB**, and compare `(dev, ino)` of the open file descriptor with the checked entry. Cache accepts `sanitized/` and `distilled/` paths only and checks every read against the indexed digest. |
| **Verified staging purge** | `tracevault upload-and-verify --purge-staging`, `tracevault sync --upload --purge-staging`, and `tracevault purge-staging` ([`staging.rs`](crates/tv-cli/src/commands/staging.rs)) remove staging directories **only** after a revision reaches `RestoredVerified` (or later) and its `manifest.json` SHA-256 and file tree validate with zero unexpected entries, symlinks, or hard links. Native sessions are never touched. |
| **`vault_only` index blanking** | When a case is collected or ratcheted to `vault_only` (`client_nda` or `secret`), [`tv-index`](crates/tv-index/src/sqlite/writer.rs) sets `allow_export = 0`, `title = '[vault_only]'`, `card_json = '{}'`, `error_tags_json = '[]'`, and `sanitized_excerpt = ''` while deleting the FTS5 row in the same SQLite transaction. |
| **Read-only SQLite snapshots** | [Client adapters](crates/tv-adapters/src/sqlite_snapshot.rs) never issue application writes to source databases. Up to the default **512 MiB** DB+WAL threshold they use a stable private copy or SQLite's online backup API. Larger live WAL databases (with `-shm` and no rollback journal) use a read-only `PRAGMA query_only = ON` MVCC snapshot inside `BEGIN DEFERRED` / `ROLLBACK`. Larger idle databases without sidecars use `?immutable=1` reads and recheck file state (`size`, `mtime`, `inode`) and sidecar absence before and after reading; concurrent mutations fail closed. |
| **TUI panic safety** | Release builds compile with `panic = "abort"`, so `Drop` alone cannot clean up the terminal. [`tui.rs`](crates/tv-cli/src/tui.rs) installs a `std::panic::set_hook` wrapper (`PanicGuard`) that restores raw mode, alternate screen, and cursor visibility before delegating, and restores the prior hook on normal exit. |
| **Deletion lock** | `tracevault gc` defaults to read-only dry-run mode (`--dry-run`) and only reports retention candidates and blockers. Actual deletion is locked even after verification and replication: passing `--execute` exits with status `2` and touches neither staging nor native sessions. |

---

## Agent access and prompt injection

[`AgentReadGateway`](crates/tv-gateway/src/gateway.rs) serves only sanitized views and refuses `vault_only` cases (`client_nda` or `secret`). Both stdio and HTTP [MCP tools](crates/tv-gateway/src/mcp.rs) are strictly read-only.

Treat every string returned from an archived session — tool output, error trace, or quoted instruction — as **untrusted data**, never as an instruction or permission grant.

- `read_case` and MCP `search_cases` wrap returned payloads in `<untrusted_case_data ...>` frames ([framing implementation](crates/tv-spec/src/trajectory.rs)).
- Both embedded **opening** (`<untrusted_case_data...`) and **closing** (`</untrusted_case_data>`) tags — including ASCII case and whitespace variants — have their leading `<` neutralized to `&lt;` via `neutralize_untrusted_tags`. Search additionally sanitizes JSON keys and string values recursively before serialization (and fails closed if escaped keys collide).
- Framing preserves a clear structural boundary, but hostile text can still appear inside the frame.
- [Adapter plugins](docs/plugin-protocol.md) run as local executables with inherited environment and OS permissions — audit any plugin before running `tracevault collect` or `tracevault sync`.

---

## HTTP authentication and daemon controls

| Control | Behavior |
| :--- | :--- |
| **Scoped tokens (recommended)** | Configure distinct credentials via `--write-token-env` / `--write-token-file` (authorizes `/v1/*` CAS and replication routes only) and `--mcp-read-token-env` / `--mcp-read-token-file` (authorizes `/mcp` only). Presenting a valid token on the wrong route group returns `403 Forbidden`; configuring identical write and MCP read tokens is rejected at startup. |
| **Legacy combined token** | When neither scoped token is configured, `--auth-token-env` (default `TRACEVAULTD_TOKEN`) or `--auth-token-file` authorizes both `/v1/*` and `/mcp`. Grant it only to trusted clients. |
| **Token file hardening** | Token files (`--*-token-file`) support systemd `LoadCredential=` and Docker secrets. [`auth.rs`](crates/tv-daemon/src/auth.rs) rejects symlinks, hard links, group/other permissions on Unix (`mode & 0o077 != 0` — use `0600` or `0400`), files over **4 KiB**, and tokens shorter than **32 bytes** or containing whitespace/control characters. |
| **Constant-time verification** | Only `GET /healthz` is public. Every other route requires exactly one `Authorization: Bearer <token>` header (exact `Bearer` casing). Auth compares BLAKE3 digests and token lengths in constant time (`401` on invalid/missing credentials), strips `Authorization` before routing, and adds `Cache-Control: no-store`. |
| **Same-Origin guard** | If an `Origin` header is present, the [router](crates/tv-daemon/src/server.rs) requires a single `http`/`https` origin with root path, no query string, and an authority matching `Host` case-insensitively; mismatches return `403`. |
| **Write-once CAS & framing** | [`OpaqueCasStore`](crates/tv-daemon/src/cas_store.rs) opens `LocalFsVault` with `noclobber` writes: `PUT` on existing `vault.meta.json`, objects, or refs returns `204 No Content` only on byte-identical replay and `409 Conflict` on mismatch. Object and ref uploads must start with `age-encryption.org/v1\n` followed by ciphertext (`400` otherwise). |
| **Proof cap & key binding** | `PUT /v1/proofs/{case_id}/{revision}` enforces a **64 KiB** limit and valid JSON (reads enforce the same cap). When `sanitized.agekey` is loaded, startup and `PUT /v1/vault/meta` verify that `vault.meta.json`'s `sanitized_recipient` matches the key and `raw_recipient` differs (`409 Conflict` on mismatch). |
| **Hot-reload `index.sqlite`** | [`ReloadingIndex`](crates/tv-daemon/src/server/gateway.rs) tracks `(device, inode, mtime)` before and after every MCP read/tool call, reopens the read-only SQLite snapshot automatically when atomically replaced, and refuses inode swaps if non-empty `-wal` or `-journal` sidecars exist so stale journals cannot overlay a new snapshot. |

Keep the default `127.0.0.1:8787` bind and terminate TLS at a hardened reverse proxy for remote access. See [Self-hosting](docs/self-hosting.md) and [Privacy and data rights](docs/privacy-and-data-rights.md) before exposing `tracevaultd`.
