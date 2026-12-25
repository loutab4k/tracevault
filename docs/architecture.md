# Architecture

This guide covers TraceVault 0.2.0's process boundaries, crate ownership, revision lifecycle, on-disk layouts, and daemon HTTP interface. Read it to trace a session from a client database to a verified CAS revision, or to decide which files and keys belong on a server.

## Processes and trust boundaries

TraceVault splits work across two independent binaries: **`tracevault`** (workstation CLI) and **`tracevaultd`** (server daemon).

```mermaid
flowchart TD
    subgraph Workstation ["Workstation — tracevault (raw + sanitized keys)"]
        client["Client databases and plugins"] --> adapters["Adapters, exclusions and linker"]
        adapters --> staging["Private plaintext staging"]
        adapters --> redact["Redaction gate"]
        redact --> index["Card + SQLite/FTS5 index"]
        staging -->|"upload-and-verify (local FS, HTTP, OpenDAL)"| pcas["Primary CAS (raw + sanitized)"]
        pcas -->|"replicate (local FS or HTTP)"| scas["Secondary CAS"]
        index --> gw["Read gateway (sanitized key only)"]
        pcas -->|"sanitized objects only"| gw
        gw --> surfaces["read / TUI / stdio MCP"]
    end

    subgraph Server ["Server — tracevaultd (no raw-custody)"]
        http["HTTP client (scoped Bearer auth)"] --> recv["Write-once CAS receiver"]
        recv --> dcas["Filesystem CAS"]
        dcas -->|"sanitized key + ref"| dsec["Secondary CAS"]
        dcas -->|"sanitized key + hot-reloading index"| dgw["Read gateway"]
        dgw --> dmcp["Streamable HTTP MCP (/mcp)"]
    end

    staging -.->|"--vault-url / config.toml"| http
    pcas -.->|"--secondary-url"| http
```

- **Local, HTTP, and cloud backends in the CLI.** The [CLI](../crates/tv-cli/src/commands/mod.rs) talks directly to a local `LocalFsVault` by default, to a remote `tracevaultd` over HTTPS via [`HttpVaultBackend`](../crates/tv-vault/src/http_backend.rs) (`--vault-url`, `--secondary-url`, or `<vault_home>/config.toml`), or to feature-gated OpenDAL cloud stores (`s3`, `webdav`, `gdrive`) configured in [`<vault_home>/config.toml`](../crates/tv-cli/src/backend/config.rs).
- **No server-side indexing.** Uploading ciphertext to `tracevaultd` does not create or update a search index. Serving HTTP MCP still requires pushing a standalone `index.sqlite` snapshot to the server.
- **Narrow read key in the CLI.** Even though collection, verification, and scrub can load both keys, the CLI's read gateway only ever loads `sanitized.agekey`.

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
| `tv-spec` | [`crates/tv-spec/src/lib.rs`](../crates/tv-spec/src/lib.rs) | Shared IDs, classifications, optional policy axes, validated relative paths, lifecycle transitions, trajectory records, `<untrusted_case_data>` framing, and JSON schemas. |
| `tv-adapters` | [`crates/tv-adapters/src/lib.rs`](../crates/tv-adapters/src/lib.rs) | Converts client databases and [external plugin output](plugin-protocol.md) into source sessions; owns linking, `exclude_paths` glob enforcement, event ordering, blob offload, card distillation, and atomic staging. |
| `tv-redact` | [`crates/tv-redact/src/engine.rs`](../crates/tv-redact/src/engine.rs) | Aho-Corasick prefiltered, `Cow`-backed redaction engine returning masked text, match counts by rule, and a flag that can escalate sensitivity. |
| `tv-vault` | [`crates/tv-vault/src/lib.rs`](../crates/tv-vault/src/lib.rs) | Separates `SanitizedVaultReader` from `VaultBackend`. Ships `LocalFsVault`, feature-gated [`HttpVaultBackend`](../crates/tv-vault/src/http_backend.rs) (`remote-http`), and [`OpenDalVault`](../crates/tv-vault/src/backend.rs) (memory, filesystem, and `cloud-backends` for S3, WebDAV, and Google Drive). |
| `tv-index` | [`crates/tv-index/src/sqlite/mod.rs`](../crates/tv-index/src/sqlite/mod.rs) | SQLite WAL database, FTS5 search, `SearchableCardSource`, revision state, monotonic policy ratchets, and rights checks. Its [cache](../crates/tv-index/src/cache.rs) accepts only validated paths under `sanitized/` and `distilled/`. |
| `tv-gateway` | [`crates/tv-gateway/src/gateway.rs`](../crates/tv-gateway/src/gateway.rs) | Combines the index, read cache, sanitized reader, and key ring. Both stdio and HTTP transports share its [MCP tools](../crates/tv-gateway/src/mcp.rs). |
| `tv-export` | [`crates/tv-export/src/exporter.rs`](../crates/tv-export/src/exporter.rs) | Selects eligible `RestoredVerified` (or later) revisions, reads cards and events with the sanitized key, and rechecks rights and digest bindings before publishing output. |
| `tv-improve` | [`crates/tv-improve/src/lib.rs`](../crates/tv-improve/src/lib.rs) | Clusters failure tags and drafts proposals from searchable cards via `SearchableCardSource` alone — requires no CAS client or key. |
| `tv-cli` | [`crates/tv-cli/src/main.rs`](../crates/tv-cli/src/main.rs) | Builds `tracevault`: discovery, sync, collection, verification, replication, staging cleanup, terminal UI, and stdio MCP across local, HTTP, and cloud backends. |
| `tv-daemon` | [`crates/tv-daemon/src/main.rs`](../crates/tv-daemon/src/main.rs) | Builds `tracevaultd`: scoped-auth write-once filesystem CAS receiver, secondary replication, hot-reloading Streamable HTTP MCP, and built-in `healthcheck`. |

## From session to revision

The Tier-1 read-only adapters are `T3Adapter`, `CodexAdapter`, `ClaudeAdapter`, `OpenCodeAdapter`, [`GeminiCliAdapter`](../crates/tv-adapters/src/gemini_cli.rs), and [`ZedAdapter`](../crates/tv-adapters/src/zed.rs). The Gemini CLI adapter replays JSONL recordings and reads legacy JSON files. The Zed adapter reads thread metadata from a SQLite snapshot during discovery and decodes JSON or zstd-compressed JSON when loading a thread.

The CLI reserves all six source names when selecting [plugins](plugin-protocol.md#discovery-and-selection). By default, `doctor` checks for the Gemini CLI directory and the Zed database file without opening either source. Explicit `--gemini-dir` and `--zed-db` paths run discovery and report counts or errors.

1. **Collect.** Select one source via `tracevault collect` (or batch-ingest new/updated sessions with `tracevault sync`). A T3 thread automatically pulls in linked Codex sessions by native reference; if none load, `--heuristic-link` can match a Codex session by working directory, timing, and text similarity. The [linker](../crates/tv-adapters/src/linker.rs) computes the case ID as `<YYYY-MM-DD>_<source>_<8-hex-sha256>`, taking the primary creation date, source name, and first 8 hex digits of SHA-256 over `source:native_id`. Each collection increments the revision number.
2. **Stage and index.** The [packager](../crates/tv-adapters/src/packager.rs) enforces `exclude_paths` globs, preserves separate source artifacts, orders events by timestamp, source, and input position, and redacts text before offloading large values. It distills a case card, records both SHA-256 and BLAKE3 per file, persists any `allow_export = false` repository veto on the manifest, and publishes the revision directory atomically by rename. SQLite stores the manifest SHA-256, classification, export flag, and (when not `vault_only`) a searchable summary.
3. **Upload and verify.** The [CLI](../crates/tv-cli/src/commands/revision.rs) validates the staged tree and manifest against SQLite (case ID, revision, manifest SHA-256, and classification). In [`workflow.rs`](../crates/tv-vault/src/workflow.rs), `check_staging` first enforces the **128 MiB** pre-upload plaintext cap on the manifest and every staged file, then uploads missing or corrupt objects (reusing valid deduplicated objects). `verify_uploaded_objects` reads back, decrypts, and verifies both BLAKE3 and SHA-256 on every newly uploaded object **before** `publish_and_verify_ref` writes the encrypted manifest reference (`put_ref` acts as the atomic commit point), verifies the reference on read-back, and stores the verification proof (`put_proof`). The CLI then runs [`complete_primary_verification`](../crates/tv-index/src/sqlite/writer.rs) in a single SQLite transaction to record sanitized object digests, advance `Distilled` through `UploadedPrimary` to `RestoredVerified`, update `latest_verified_revision`, and save `snapshot_id` + `verified_at`. Pass `--purge-staging` (or run `tracevault purge-staging` later) to remove verified plaintext staging directories without touching native client sessions.
4. **Read or scrub.** Search queries SQLite alone. For a permitted read, the gateway resolves one file path from the target verified revision; a cache miss fetches a single sanitized object. `scrub` checks the stored manifest reference against the indexed manifest digest and verifies every object in both `raw` and `sanitized` domains.
5. **Replicate.** The [CLI copier](../crates/tv-cli/src/commands/replicate_cmd.rs) accepts a `RestoredVerified` or `ReplicatedSecondary` revision, decrypts the reference with the sanitized key (pinned to the indexed manifest SHA-256), validates metadata, copies both object domains and the encrypted reference to either a non-overlapping `--secondary-dir` or a remote `--secondary-url` (`tracevaultd`), and verifies ciphertext BLAKE3 digests on read-back. The [server copier](../crates/tv-daemon/src/replicator.rs) performs the copy server-side and returns a report and proof without advancing the workstation index.

## Search, reads, and improvement

> [!NOTE]
> **Searchable does not yet mean readable.** Collection commits the SQLite index and records object digests before `upload-and-verify` uploads encrypted sanitized objects to the CAS. A newly collected case with no verified revision yet can appear in search results before its card or events can be read through the gateway or exported.

`tracevault read` and MCP `read_case` default to **`latest_verified_revision`** when available (falling back to `latest_revision` only if no revision has been verified yet), so collecting a newly staged `rev-(N+1)` never breaks reading an already-verified `rev-N`. Pass `--revision` to inspect a specific revision.

| View | Source file | Pagination & limits | Notes |
| --- | --- | --- | --- |
| `card` | `distilled/card.json` | Returned in full | Distilled summary and tags. |
| `outline` | `sanitized/events.jsonl` | CLI/MCP default `--limit 50`, `--offset 0`; gateway clamps to `1–200` events | Renders a short preview per event. |
| `events` | `sanitized/events.jsonl` | CLI/MCP default `--limit 50`, `--offset 0`; gateway clamps to `1–200` events | Full redacted event payloads (offloaded blobs remain previews + refs). |
| `blob` | `sanitized/blobs/<sha256>.txt` | CLI default `--limit 8192`, MCP default `65,536`; gateway clamps to `1–65,536` characters from `--offset` | Honors `--limit`; requires `--blob-ref` with the full lowercase SHA-256 digest. |

- **Prompt-injection framing and pagination attributes.** Agent-facing reads (`Gateway::read_case` and `tracevault read`) wrap returned payloads in `<untrusted_case_data ...>` ([`trajectory.rs`](../crates/tv-spec/src/trajectory.rs)). Paged views (`outline`, `events`, and `blob`) include `offset`, `returned`, `total`, and `has_more` attributes directly on the opening tag so agents can advance to `offset + returned`. Framing neutralizes **both opening and closing** `<untrusted_case_data` / `</untrusted_case_data` tags (case- and whitespace-insensitive) to `&lt;`.
- **Unframed human TUI.** `tracevault tui` calls [`AgentReadGateway::read_case_unframed`](../crates/tv-gateway/src/gateway.rs) so terminal rendering parses clean JSON and event lines directly while keeping every `vault_only`, cache-verification, and sanitized-layer guard intact.

### Improvement pipeline

`tv-improve` works strictly from searchable cards through the [`SearchableCardSource`](../crates/tv-index/src/lib.rs) trait (no CAS access or keys). All three subcommands (`cluster`, `propose`, and `eval`) accept `--allow-rights` (`own-open`, `own-private`; `client-nda` is rejected) and `--repo` to scope analysis consistently across clustering, proposal evidence, and holdout evaluation:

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

- **Implemented states:** Collection first records `Distilled` in SQLite. `upload-and-verify` atomically advances through `UploadedPrimary` to `RestoredVerified` after a full round-trip check. `replicate` advances to `ReplicatedSecondary`.
- **Proof bindings:** `RestoreProof`, `SecondaryReplicationProof`, and `ExactLinkProof` bind to a `(case_id, revision)` pair. Cleanup transitions additionally require a `NativeDeleteProof` bound to the artifact ID.

> [!WARNING]
> **Native-session deletion is locked.** The CLI stops at `ReplicatedSecondary`. [Garbage collection](../crates/tv-cli/src/gc.rs) (`tracevault gc`) defaults to dry-run inspection (passing `--execute` exits with status `2`); no command performs `CleanupEligible`, `Quarantined`, or `Cleaned`. Only verified plaintext staging copies can be removed with `tracevault purge-staging` or `--purge-staging`.

## Workstation layout

[Path resolution](../crates/tv-cli/src/paths.rs) selects `<vault_home>` in this order:

1. `--vault-home`
2. `TRACEVAULT_HOME`
3. `CASE_VAULT_HOME`
4. `~/.local/share/tracevault` (default)

User-wide defaults live at `<vault_home>/policy.toml`, and optional remote/cloud backend settings live at `<vault_home>/config.toml`. `--vault-dir` overrides the local CAS root (default `<vault_home>/vault`); `--vault-url` overrides the backend to a remote `tracevaultd` endpoint without reusing credentials from `config.toml`.

```text
<vault_home>/
├── config.toml                               # optional backend config (local, http, s3, webdav, gdrive)
├── policy.toml                               # optional user policy
├── keys/
│   ├── sanitized.agekey                      # decrypts sanitized/, distilled/, refs/
│   └── raw.agekey                            # workstation + offline recovery only
├── index.sqlite                              # WAL database + FTS5 index
├── cache/<case_id>/rev-<N>/                  # read-through cache (~256 MiB mtime target)
│   ├── distilled/card.json
│   ├── sanitized/events.jsonl
│   └── sanitized/blobs/<sha256>.txt
└── staging/cases/<case_id>/rev-<N>/          # plaintext staging (removable after verification)
    ├── manifest.json
    ├── raw/<artifact_filename>
    ├── sanitized/events.jsonl
    ├── sanitized/blobs/<sha256>.txt
    └── distilled/card.json
```

- **Staging** retains plaintext after verification by default so you can inspect or re-upload locally. T3, OpenCode, and Zed store session-specific SQLite exports. Codex, Claude Code, and Gemini CLI preserve original source file bytes. Plugins save their complete `load` response. Run `tracevault upload-and-verify --purge-staging`, `tracevault sync --upload --purge-staging`, or `tracevault purge-staging` to delete verified staging copies while leaving native client databases untouched.
- **Read cache** stores only verified `sanitized/` and `distilled/` files needed for reads, targets `256 MiB`, and evicts older entries by modification time (`mtime`).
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
| `objects/{raw\|sanitized}/<prefix2>/<blake3>.zst.age` | zstd level 3 + domain age ciphertext | `<prefix2>` is the first two hex digits of the plaintext BLAKE3 digest. `distilled/` shares the `sanitized` domain. Default decompressed object cap: `128 MiB`; ciphertext transfer cap: `256 MiB`. |
| `refs/<case_id>/rev-<N>.json.age` | JSON manifest encrypted to `sanitized_recipient` | `files_sha256` and `files_blake3` map the same logical paths to both digests. Persists effective classification and `allow_export`. The sanitized key holder can see source paths and raw artifact hashes in the manifest. |
| `proofs/<case_id>/rev-<N>.proof.json` | Plaintext JSON | Records `case_id`, `revision`, `snapshot_id`, `verified_files`, and `verified_at` (max `64 KiB` on `tracevaultd`). Replication copies metadata, objects, and encrypted reference; the server returns a separate proof of the copy. |

## Differences from the draft RFCs

On-disk vault and policy layouts match the synchronized RFC drafts, while several draft capabilities remain post-v0.2 work:

| Draft RFC | Implemented today | Not yet wired in CLI |
| --- | --- | --- |
| [RFC-0001: Open Trajectory Format](../spec/RFC-0001-open-trajectory-format.md) | `gc` defaults to `--dry-run` (`--execute` disabled); `exclude_paths` globs and repository `allow_export = false` vetoes are enforced; `redact_extra_patterns` masks matching text without auto-escalation. | Destructive `gc` execution, OpenTelemetry export, and configurable hard-escalation rules. |
| [RFC-0002: Split-Key CAS Vault](../spec/RFC-0002-split-key-cas-vault.md) | `0600` file identities, local FS + remote HTTP `tracevaultd` + OpenDAL cloud (`s3`, `webdav`, `gdrive`) CLI backends, write-once daemon CAS, verified staging purge, and mtime-based cache eviction. | OS keychain storage, packed CLI uploads, SFTP CLI backend selection, and restic migration. |

## Positioning vs. Zed Delta / DeltaDB

TraceVault and Zed Delta / DeltaDB operate at complementary layers rather than competing for the same job:

| Layer | Focus | Primary job |
| --- | --- | --- |
| **Zed Delta / DeltaDB** | Collaborative team workflow | Live code review, sharing work between commits, and replacing pull requests while code is being written. |
| **TraceVault** | Local-first split-key archive & AI-lab data plane | Post-quantum (`age::pq`) split-key isolation, monotonic `client_nda` / `vault_only` governance, verified off-machine backups, rights-gated dataset exports (`Parquet`, `ATIF-v1.6`, `SFT`, `DPO`, `RLVR`, `SWE-bench`), and Fix Ladder failure improvement across heterogeneous coding agents. |

Use a live-review layer while collaborating on in-progress code, and TraceVault to preserve, search, govern, and learn from completed trajectories across all your coding agents. The [roadmap](roadmap.md) covers the native Zed adapter and planned Agent Client Protocol interoperability.

## Server interfaces

The [`tracevaultd` router](../crates/tv-daemon/src/server.rs) exposes a public `/healthz` endpoint outside the concurrency cap (returning `503` with `"draining": true` once shutdown begins), applies a shared concurrency cap of **`32`** active requests (`MAX_CONCURRENCY = 32`, shared with the blocking worker pool and streaming object transfers) to `/v1/*` and `/mcp`, and protects every authenticated endpoint with constant-time Bearer authentication and same-origin checks.

- **Scoped tokens (recommended):** Configure `--write-token-file` / `--write-token-env` for `/v1/*` and `--mcp-read-token-file` / `--mcp-read-token-env` for `/mcp` (tokens must be distinct, `>= 32` bytes, with no whitespace or control characters). Presenting a valid token to the wrong route group (such as using an MCP read token against `/v1/*`) returns HTTP **`403 Forbidden`**; missing or unrecognized credentials return **`401 Unauthorized`**. Legacy combined `--auth-token-env` / `--auth-token-file` remains supported for single-token setups.
- **Write-once CAS and age framing:** `OpaqueCasStore` enables no-clobber writes on objects and refs: replaying byte-for-byte identical ciphertext returns `204`, while different bytes for an existing digest or `(case_id, revision)` return **`409 Conflict`**. `PUT /v1/objects/...` and `PUT /v1/refs/...` also require non-empty payloads starting with the `age-encryption.org/v1\n` header.
- **Hot-reloading `index.sqlite`:** When `/mcp` is enabled, [`ReloadingIndex`](../crates/tv-daemon/src/server/gateway.rs) tracks `(device, inode, mtime)` of `index.sqlite` on Unix. Atomically replacing `index.sqlite` with a standalone snapshot (`PRAGMA journal_mode=DELETE`) reloads the reader on the next call without restarting the daemon, rejecting any leftover non-empty `-wal` or `-journal` sidecars on inode change.
- **Built-in health probe:** Run `tracevaultd healthcheck [--url http://127.0.0.1:8787/healthz] [--timeout-secs 5]` to probe `/healthz` and verify a `200 OK` JSON response with `"ok": true` without requiring `curl` in containers.

| Method | Path | Auth scope | Max body | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Public | — | Health and capability status (`ok`, `draining`, `format_version`, `raw_custody`, `mcp_enabled`, `secondary_configured`); returns `503` while draining. |
| `GET`, `PUT` | `/v1/vault/meta` | Write (or legacy) | `1 MiB` | Read or write-once initialize `vault.meta.json`. |
| `GET`, `HEAD`, `PUT` | `/v1/objects/{domain}/{digest}` | Write (or legacy) | `256 MiB` | Transfer opaque `age-encryption.org/v1` objects in `raw` or `sanitized` (`409` on differing overwrite). |
| `GET` | `/v1/refs` | Write (or legacy) | — | List stored case IDs and revisions. |
| `GET`, `PUT` | `/v1/refs/{case_id}/{revision}` | Write (or legacy) | `256 MiB` | Read or write-once store an encrypted manifest reference (`age-encryption.org/v1`, `409` on differing overwrite). |
| `PUT` | `/v1/proofs/{case_id}/{revision}` | Write (or legacy) | **`64 KiB`** | Store primary verification proof (must be valid JSON). |
| `POST` | `/v1/replicate/{case_id}/{revision}` | Write (or legacy) | — | Copy revision to configured secondary directory and verify copied ciphertext (requires sanitized key and secondary directory). |
| Any | `/mcp` | MCP read (or legacy) | `4 MiB` | Streamable HTTP MCP when an MCP credential, sanitized key, and readable `index.sqlite` are configured at startup. Returns HTTP `503` when disabled. |

The CAS receiver can run without a sanitized key or index; in that keyless mode, authorized requests to `/mcp` receive HTTP `503`.

See [self-hosting](self-hosting.md) for deployment and [privacy and data rights](privacy-and-data-rights.md) for policy enforcement.
