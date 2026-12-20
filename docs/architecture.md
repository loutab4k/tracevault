# Architecture

This guide covers TraceVault 0.2.0-dev's process boundaries, crate ownership, revision lifecycle, on-disk layouts, and daemon HTTP interface. Read it to trace a session from a client database to a verified CAS revision, or to decide which files and keys belong on a server.

## Processes and trust boundaries

TraceVault splits work across two independent binaries: **`tracevault`** (workstation CLI) and **`tracevaultd`** (server daemon).

```mermaid
flowchart TD
    subgraph Workstation ["Workstation — tracevault (raw + sanitized keys)"]
        client["Client databases and plugins"] --> adapters["Adapters and linker"]
        adapters --> staging["Private plaintext staging"]
        adapters --> redact["Redaction gate"]
        redact --> index["Card + SQLite/FTS5 index"]
        staging -->|"upload-and-verify (filesystem)"| pcas["Primary CAS (raw + sanitized)"]
        pcas -->|"replicate (filesystem)"| scas["Secondary CAS"]
        index --> gw["Read gateway (sanitized key only)"]
        pcas -->|"sanitized objects only"| gw
        gw --> surfaces["read / TUI / stdio MCP"]
    end

    subgraph Server ["Server — tracevaultd (no raw-custody)"]
        http["HTTP client (Bearer auth)"] --> recv["Opaque CAS receiver"]
        recv --> dcas["Filesystem CAS"]
        dcas -->|"sanitized key + ref"| dsec["Secondary CAS"]
        dcas -->|"sanitized key + index snapshot"| dgw["Read gateway"]
        dgw --> dmcp["Streamable HTTP MCP (/mcp)"]
    end
```

- **No CLI-to-daemon HTTP push.** The [CLI](../crates/tv-cli/src/commands.rs) uses local filesystem paths for upload and replication; it does not make HTTP requests to `tracevaultd`. Clients talking to the [HTTP API](../crates/tv-daemon/src/server.rs) must transfer metadata, objects, and references themselves.
- **No server-side indexing.** Uploading ciphertext to the CAS receiver does not create or update a search index.
- **Narrow read key in the CLI.** Even though other `tracevault` subcommands can load both keys, the CLI's read gateway only ever uses `sanitized.agekey`.

> [!IMPORTANT]
> **Build `tv-cli` and `tv-daemon` in separate Cargo invocations.** Only `tv-cli` enables `tv-vault/raw-custody`. Building both workspace members in a single `cargo build` can pull raw-key code into `tracevaultd` through Cargo feature unification.
>
> ```sh
> cargo build --release --locked -p tv-cli
> cargo build --release --locked -p tv-daemon
> ```
>
> See [build isolation and key custody](../SECURITY.md) for binary verification steps.

## Workspace crates

| Crate | Entry point | Responsibility |
| --- | --- | --- |
| `tv-spec` | [`crates/tv-spec/src/lib.rs`](../crates/tv-spec/src/lib.rs) | Shared IDs, classifications, validated relative paths, lifecycle transitions, trajectory records, and JSON schemas. |
| `tv-adapters` | [`crates/tv-adapters/src/lib.rs`](../crates/tv-adapters/src/lib.rs) | Converts client databases and [external plugin output](plugin-protocol.md) into source sessions; owns linking, event ordering, blob offload, card distillation, and atomic staging. |
| `tv-redact` | [`crates/tv-redact/src/engine.rs`](../crates/tv-redact/src/engine.rs) | Redaction engine returning masked text, match counts by rule, and a flag that can escalate sensitivity. |
| `tv-vault` | [`crates/tv-vault/src/lib.rs`](../crates/tv-vault/src/lib.rs) | Separates `SanitizedVaultReader` from the wider `VaultBackend` used for writes and opaque transfers. [`OpenDalVault`](../crates/tv-vault/src/backend.rs) includes library-level configs for memory, filesystem, S3, WebDAV, and Google Drive. |
| `tv-index` | [`crates/tv-index/src/sqlite.rs`](../crates/tv-index/src/sqlite.rs) | SQLite WAL database, FTS5 search, revision state, and rights checks. Its [cache](../crates/tv-index/src/cache.rs) accepts only validated paths under `sanitized/` and `distilled/`. |
| `tv-gateway` | [`crates/tv-gateway/src/gateway.rs`](../crates/tv-gateway/src/gateway.rs) | Combines the index, read cache, sanitized reader, and key ring. Both stdio and HTTP transports share its [MCP tools](../crates/tv-gateway/src/mcp.rs). |
| `tv-export` | [`crates/tv-export/src/exporter.rs`](../crates/tv-export/src/exporter.rs) | Selects eligible latest revisions, reads cards and events with the sanitized key, and rechecks rights before publishing output. |
| `tv-improve` | [`crates/tv-improve/src/lib.rs`](../crates/tv-improve/src/lib.rs) | Clusters failure tags and drafts proposals from searchable cards in SQLite alone — requires no CAS client or key. |
| `tv-cli` | [`crates/tv-cli/src/main.rs`](../crates/tv-cli/src/main.rs) | Builds `tracevault`: collection, verification, replication, terminal UI, and stdio MCP. |
| `tv-daemon` | [`crates/tv-daemon/src/main.rs`](../crates/tv-daemon/src/main.rs) | Builds `tracevaultd`: authenticated filesystem CAS receiver, secondary replication, and Streamable HTTP MCP. |

## From session to revision

1. **Collect.** Select one source. A T3 thread automatically pulls in linked Codex sessions by native reference; if none load, `--heuristic-link` can match a Codex session by working directory, timing, and text similarity. The [linker](../crates/tv-adapters/src/linker.rs) computes the case ID as `<YYYY-MM-DD>_<source>_<8-hex-sha256>`, taking the primary creation date, source name, and first 8 hex digits of SHA-256 over `source:native_id`. Each collection increments the revision number.
2. **Stage and index.** The [packager](../crates/tv-adapters/src/packager.rs) preserves separate source artifacts, orders events by timestamp, source, and input position, and redacts text before offloading large values. It distills a case card, records both SHA-256 and BLAKE3 per file, and publishes the revision directory atomically by rename. SQLite stores the manifest SHA-256, classification, and (when permitted) a searchable summary.
3. **Upload and verify.** The [CLI](../crates/tv-cli/src/commands/revision.rs) validates the staged manifest against SQLite (case ID, revision, and classification). The [vault workflow](../crates/tv-vault/src/workflow.rs) reuses verified objects, replaces corrupt copies, reads back the encrypted manifest reference, restores every listed object, and verifies both SHA-256 and BLAKE3 digests before writing a verification proof. The CLI then records sanitized object addresses and verification metadata in SQLite.
4. **Read or scrub.** Search queries SQLite alone. For a permitted read, the gateway resolves one file path from the indexed revision; a cache miss fetches a single sanitized object. `scrub` checks the stored manifest reference against the indexed manifest digest and verifies every object in both `raw` and `sanitized` domains.
5. **Replicate.** The [CLI copier](../crates/tv-cli/src/commands/replicate_cmd.rs) accepts a verified or already replicated revision, decrypts the reference with the sanitized key, validates metadata, copies both object domains and the encrypted reference to a non-overlapping filesystem root, and verifies ciphertext BLAKE3 digests on read-back. The [server copier](../crates/tv-daemon/src/replicator.rs) performs the copy server-side and returns a report and proof without advancing the workstation index.

## Search, reads, and improvement

> [!NOTE]
> **Searchable does not yet mean readable.** Collection commits the SQLite index and records object digests before `upload-and-verify` uploads encrypted sanitized objects to the CAS. A newly collected, unverified revision can therefore appear in search results before its card or events can be read through the gateway or exported.

`tracevault read` targets the latest revision by default; pass `--revision` to inspect an earlier one.

| View | Source file | Pagination & limits | Notes |
| --- | --- | --- | --- |
| `card` | `distilled/card.json` | Returned in full | Distilled summary and tags. |
| `outline` | `sanitized/events.jsonl` | CLI defaults: `--offset 0`, `--limit 50`; gateway clamps count to `1–200` | Renders a short preview per event. |
| `events` | `sanitized/events.jsonl` | CLI defaults: `--offset 0`, `--limit 50`; gateway clamps count to `1–200` | Full redacted event payloads (offloaded blobs remain previews + refs). |
| `blob` | `sanitized/blobs/<sha256>.txt` | Returns up to `65,536` characters from `--offset`; event `--limit` is ignored | Requires `--blob-ref` with the full lowercase SHA-256 digest. |

### Improvement pipeline

`tv-improve` works strictly from searchable cards in SQLite (no CAS access or keys):

- **Fix Ladder.** [`proposal.rs`](../crates/tv-improve/src/proposal.rs) maps a failure tag to one of five escalating intervention levels:
  1. **Test or lint check** (`TestLinterHook`)
  2. **Tool or CLI guard** (`ToolOrCliGuard`)
  3. **Project rule** (`ProjectRule`)
  4. **Shared policy change** (`SharedPolicy`)
  5. **Prompt hint** (`PromptHint`)
- **Holdout evaluation.** [`eval.rs`](../crates/tv-improve/src/eval.rs) splits case IDs with a deterministic SHA-256 partition and measures the share of tagged holdout cases with at least one tag covered by a training cluster. No proposed change executes during evaluation.

## Artifact lifecycle

[`ArtifactLifecycle<S>`](../crates/tv-spec/src/state.rs) encodes the next allowed operation in the Rust type system, while persisted rows store `ArtifactState` with runtime transition guards.

```mermaid
flowchart LR
    s1["Discovered"] --> s2["Collected"]
    s2 --> s3["Sanitized"]
    s3 --> s4["Distilled"]
    s4 --> s5["UploadedPrimary"]
    s5 --> s6["RestoredVerified"]
    s6 --> s7["ReplicatedSecondary"]
    s7 -.->|"locked"| s8["CleanupEligible"]
    s8 -.-> s9["Quarantined"]
    s9 -.-> s10["Cleaned"]
```

- **Implemented states:** Collection first records `Distilled` in SQLite. `upload-and-verify` advances through `UploadedPrimary` to `RestoredVerified` after a full round-trip check. `replicate` advances to `ReplicatedSecondary`.
- **Proof bindings:** `RestoreProof`, `SecondaryReplicationProof`, and `ExactLinkProof` bind to a `(case_id, revision)` pair. Cleanup transitions additionally require a `NativeDeleteProof` bound to the artifact ID.

> [!WARNING]
> **Deletion is locked.** The CLI stops at `ReplicatedSecondary`. [Garbage collection](../crates/tv-cli/src/gc.rs) (`tracevault gc`) supports `--dry-run` only; no command performs `CleanupEligible`, `Quarantined`, or `Cleaned`.

## Workstation layout

[Path resolution](../crates/tv-cli/src/paths.rs) selects `<vault_home>` in this order:

1. `--vault-home`
2. `TRACEVAULT_HOME`
3. `CASE_VAULT_HOME`
4. `~/.local/share/tracevault` (default)

User-wide defaults live at `<vault_home>/policy.toml`. `--vault-dir` overrides only the CAS root, which otherwise defaults to `<vault_home>/vault`.

```text
<vault_home>/
├── policy.toml                               # optional user policy
├── keys/
│   ├── sanitized.agekey                      # decrypts sanitized/, distilled/, refs/
│   └── raw.agekey                            # workstation + offline recovery only
├── index.sqlite                              # WAL database + FTS5 index
├── cache/<case_id>/rev-<N>/                  # read-through cache (~256 MiB mtime target)
│   ├── distilled/card.json
│   ├── sanitized/events.jsonl
│   └── sanitized/blobs/<sha256>.txt
└── staging/cases/<case_id>/rev-<N>/          # plaintext retained after verification
    ├── manifest.json
    ├── raw/<artifact_filename>
    ├── sanitized/events.jsonl
    ├── sanitized/blobs/<sha256>.txt
    └── distilled/card.json
```

- **Staging retains plaintext** after verification: T3 and OpenCode store session-specific SQLite exports, Codex and Claude Code preserve original source file bytes, and plugins save their complete `load` response.
- **Read cache** stores only files needed for reads, targets `256 MiB`, and evicts older entries by modification time (`mtime`).
- **Digest split:** A blob filename is the **SHA-256** of its full redacted content; its CAS object path uses **BLAKE3**.

## Vault layout

[Path helpers](../crates/tv-vault/src/cas.rs) and the [daemon metadata store](../crates/tv-daemon/src/cas_store.rs) address objects relative to `<vault_dir>`:

```text
<vault_dir>/
├── vault.meta.json
├── objects/
│   ├── raw/<prefix2>/<blake3>.zst.age
│   └── sanitized/<prefix2>/<blake3>.zst.age
├── refs/<case_id>/rev-<N>.json.age
└── proofs/<case_id>/rev-<N>.proof.json
```

| Path | Format & encryption | Details & limits |
| --- | --- | --- |
| `vault.meta.json` | Plaintext JSON | Sets `format_version: "0.2"` and `hash_algorithm: "blake3"`. Stores distinct `raw_recipient` and `sanitized_recipient` public keys; initialization verifies existing recipients against local keys. |
| `objects/{raw\|sanitized}/<prefix2>/<blake3>.zst.age` | zstd level 3 + domain age ciphertext | `<prefix2>` is the first two hex digits of the plaintext BLAKE3 digest. `distilled/` shares the `sanitized` domain. Default decompressed object cap: `128 MiB`; OpenDAL ciphertext read cap: `256 MiB`. |
| `refs/<case_id>/rev-<N>.json.age` | JSON manifest encrypted to `sanitized_recipient` | `files_sha256` and `files_blake3` map the same logical paths to both digests. The sanitized key holder can see source paths and raw artifact hashes in the manifest. |
| `proofs/<case_id>/rev-<N>.proof.json` | Plaintext JSON | Records `case_id`, `revision`, `snapshot_id`, `verified_files`, and `verified_at`. Replication copies metadata, objects, and encrypted reference; the server returns a separate proof of the copy. |

## Differences from the draft RFCs

On-disk vault and policy layouts match the synchronized RFC drafts, while several draft capabilities remain future work:

| Draft RFC | Implemented today | Not yet wired in CLI |
| --- | --- | --- |
| [RFC-0001: Open Trajectory Format](../spec/RFC-0001-open-trajectory-format.md) | `gc` requires `--dry-run` explicitly; `redact_extra_patterns` masks matching text without auto-escalation. | Destructive `gc` execution, OpenTelemetry export, and configurable hard-escalation rules. |
| [RFC-0002: Split-Key CAS Vault](../spec/RFC-0002-split-key-cas-vault.md) | `0600` file identities, per-object filesystem storage, and mtime-based cache eviction. | OS keychain storage, packed CLI uploads, SFTP CLI backend selection, and restic migration. |

## Server interfaces

The [`tracevaultd` router](../crates/tv-daemon/src/server.rs) exposes a public health check and protects every other endpoint with Bearer authentication.

| Method | Path | Auth | Max body | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Public | — | Health and capability status (`ok`, `format_version`, `raw_custody`, `mcp_enabled`, `secondary_configured`). |
| `GET`, `PUT` | `/v1/vault/meta` | Bearer | `1 MiB` | Read or initialize `vault.meta.json`. |
| `GET`, `HEAD`, `PUT` | `/v1/objects/{domain}/{digest}` | Bearer | `256 MiB` | Transfer opaque encrypted objects in the `raw` or `sanitized` domain. |
| `GET` | `/v1/refs` | Bearer | — | List stored case IDs and revisions. |
| `GET`, `PUT` | `/v1/refs/{case_id}/{revision}` | Bearer | `256 MiB` | Read or write an encrypted manifest reference. |
| `PUT` | `/v1/proofs/{case_id}/{revision}` | Bearer | `256 MiB` | Store primary verification proof bytes. |
| `POST` | `/v1/replicate/{case_id}/{revision}` | Bearer | — | Copy revision to configured secondary directory and verify copied ciphertext (requires sanitized key and secondary directory). |
| Any | `/mcp` | Bearer | `4 MiB` | Streamable HTTP MCP when a sanitized key and readable index are loaded at startup. Returns HTTP `503` when disabled. |

The CAS receiver can run without a sanitized key or index; in that keyless mode, authenticated requests to `/mcp` receive HTTP `503`.

See [self-hosting](self-hosting.md) for deployment and [privacy and data rights](privacy-and-data-rights.md) for policy enforcement.
