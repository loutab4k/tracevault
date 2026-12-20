# Architecture

Use this guide to trace a session from its client database to a verified
revision, or to decide which files and keys belong on a server. It describes
the Rust implementation of TraceVault 0.2.0-dev.

## Processes and trust boundaries

```text
Workstation (tracevault)
  client data -> adapters -> linked case -> private staging
                                  |            |
                             redaction         | upload-and-verify
                                  |            v
                             card + index   primary CAS -> secondary CAS
                                  |            |
                                  +-> gateway <-+  sanitized objects only
                                         |
                                   read / TUI / stdio MCP

Server (tracevaultd)
  HTTP client -> authenticated CAS receiver -> filesystem CAS
                                                    |
                           sanitized key + ref -----+-> secondary CAS
                           sanitized key + index ---+-> gateway -> HTTP MCP
```

The two processes can run independently. The [CLI](../crates/tv-cli/src/commands.rs)
uses filesystem paths for upload and replication. It does not send an HTTP
request to the daemon. A client of the [HTTP API](../crates/tv-daemon/src/server.rs)
must transfer the relevant metadata, objects and references. CAS uploads
do not construct a search index.

Only `tv-cli` requests `tv-vault/raw-custody`. **Build `tv-cli` and `tv-daemon`
in separate Cargo invocations** to keep raw-key code out of the server.
See [build isolation and key custody](../SECURITY.md). The CLI's gateway
uses a sanitized key even though other commands in that binary can load both.

## Workspace ownership

- [tv-spec](../crates/tv-spec/src/lib.rs) supplies shared IDs, classifications,
  validated paths, lifecycle transitions, trajectory records and JSON schemas.
- [tv-adapters](../crates/tv-adapters/src/lib.rs) converts client records and
  [external plugin output](plugin-protocol.md) into source sessions. It owns
  linking, ordering, blob offload, card distillation and atomic staging.
- [tv-redact](../crates/tv-redact/src/engine.rs) returns masked text, counts
  by rule and a flag that can raise sensitivity.
- [tv-vault](../crates/tv-vault/src/lib.rs) separates `SanitizedVaultReader`
  from the wider `VaultBackend` used for writes and opaque object transfers.
  [OpenDalVault](../crates/tv-vault/src/backend.rs) has memory, filesystem,
  S3, WebDAV and Google Drive configurations at the library level.
- [tv-index](../crates/tv-index/src/sqlite.rs) owns the SQLite WAL database,
  FTS5 search, revision state and rights checks. Its [cache](../crates/tv-index/src/cache.rs)
  accepts only validated paths under `sanitized/` and `distilled/`.
- [tv-gateway](../crates/tv-gateway/src/gateway.rs) combines the index, cache,
  sanitized reader and key ring. Both transports reuse its [MCP tools](../crates/tv-gateway/src/mcp.rs).
- [tv-export](../crates/tv-export/src/exporter.rs) selects eligible latest
  revisions and reads cards and events with the sanitized key. It checks
  rights again before publishing the output file.
- [tv-improve](../crates/tv-improve/src/lib.rs) works from searchable cards in
  SQLite. It needs no CAS client or key.
- [tv-cli](../crates/tv-cli/src/main.rs) builds `tracevault`, including
  collection, verification, replication, the terminal UI and stdio MCP.
- [tv-daemon](../crates/tv-daemon/src/main.rs) builds `tracevaultd`. It
  serves a filesystem CAS, secondary replication and Streamable HTTP MCP.

## From session to revision

1. **Collect.** Select one source. A T3 thread can bring in Codex sessions
   by native reference. If no linked session loads, `--heuristic-link` can
   match a Codex session by working directory, timing and text similarity.
   The [linker](../crates/tv-adapters/src/linker.rs) derives the case ID
   from the primary creation date, source and the first eight hex digits
   of SHA-256 over `source:native_id`. Each collection increments the revision.
2. **Stage and index.** The [packager](../crates/tv-adapters/src/packager.rs)
   preserves separate source artifacts, orders events by timestamp, source
   and input position, and redacts content before offloading large values.
   It derives a card, records SHA-256 and BLAKE3 per file and publishes the
   revision directory by rename. The index records the manifest SHA-256,
   classification and a searchable summary where permitted.
3. **Upload and verify.** The [CLI](../crates/tv-cli/src/commands/revision.rs)
   checks the staged manifest against the index, including its case,
   revision and classification. The [vault workflow](../crates/tv-vault/src/workflow.rs)
   reuses verified objects, replaces corrupt copies and reads back the
   encrypted manifest reference. It restores every listed object and
   checks both digests before writing a proof. The CLI records sanitized
   object addresses and verification metadata in SQLite.
4. **Read or scrub.** Search uses the index alone. For a permitted read, the
   gateway resolves one path from the indexed revision. A cache miss requires
   one sanitized object. `scrub` checks the stored reference against the
   indexed manifest digest and verifies every object in both domains.
5. **Replicate.** The [CLI copier](../crates/tv-cli/src/commands/replicate_cmd.rs)
   accepts a verified or already replicated revision. It uses the sanitized
   key to open the reference, checks metadata and copies both domains and
   the encrypted reference to a non-overlapping filesystem root. It compares
   ciphertext BLAKE3 digests after read-back. The [server copier](../crates/tv-daemon/src/replicator.rs)
   returns a report and proof without advancing the workstation index.

## Search, reads and improvement

Search can find a permitted case as soon as collection commits the
index. Reading or exporting its files requires `upload-and-verify` to
upload the encrypted sanitized objects to the vault CAS; collection
records their digests in the index before upload. A new, unverified
revision can therefore appear in search before its card is readable
through the gateway. `tracevault read` selects the latest revision by
default. Use `--revision` to select an earlier one.

- **Card** reads `distilled/card.json` in full.
- **Outline and events** both use `sanitized/events.jsonl`. The CLI starts
  at offset zero and requests 50 events by default. The gateway clamps
  the event count to 1–200. Outline renders a short preview per event.
- **Blob** requires `--blob-ref` with the full lowercase SHA-256 digest.
  The gateway returns up to 65,536 characters starting at `--offset`.
  The event `--limit` does not apply to a blob.

The [Fix Ladder](../crates/tv-improve/src/proposal.rs) proposes a test or
lint check, a tool or CLI guard, a project rule, a shared policy change
or a prompt hint based on the failure tag. [Holdout evaluation](../crates/tv-improve/src/eval.rs)
uses a deterministic SHA-256 partition of case IDs. It measures the share
of tagged holdout cases with at least one tag represented by a training
cluster. No proposed change runs during evaluation.

## Artifact lifecycle

[`ArtifactLifecycle<S>`](../crates/tv-spec/src/state.rs) encodes the next
operation in the Rust type. Persisted state uses `ArtifactState` and runtime
transition checks. The full model is larger than the set of commands currently
available.

```text
Discovered -> Collected -> Sanitized -> Distilled
  -> UploadedPrimary -> RestoredVerified -> ReplicatedSecondary
  -> CleanupEligible -> Quarantined -> Cleaned
```

Collection first records `Distilled` in SQLite. `upload-and-verify` records
`UploadedPrimary` and `RestoredVerified` after a successful round trip.
`replicate` can then record `ReplicatedSecondary`.

The model binds `RestoreProof`, `SecondaryReplicationProof` and
`ExactLinkProof` to a case and revision. Cleanup also requires a
`NativeDeleteProof` bound to the artifact ID. The CLI stops at
`ReplicatedSecondary`. [Garbage collection](../crates/tv-cli/src/gc.rs)
supports only a dry run. No command performs the final three transitions.

## Workstation layout

[Path resolution](../crates/tv-cli/src/paths.rs) checks `--vault-home`,
`TRACEVAULT_HOME`, then `CASE_VAULT_HOME`, in that order. The normal default
is `~/.local/share/tracevault`. The user policy is `<vault_home>/policy.toml`.
`--vault-dir` overrides only the CAS root, which defaults to `<vault_home>/vault`.

```text
<vault_home>/
  policy.toml                                optional
  keys/sanitized.agekey
  keys/raw.agekey
  index.sqlite
  cache/<case_id>/rev-<N>/
    distilled/card.json
    sanitized/events.jsonl
    sanitized/blobs/<sha256>.txt
  staging/cases/<case_id>/rev-<N>/
    manifest.json
    raw/<artifact_filename>
    sanitized/events.jsonl
    sanitized/blobs/<sha256>.txt
    distilled/card.json
```

Staging retains plaintext after verification. T3 and OpenCode save
session-specific SQLite exports. Codex and Claude Code preserve the source
file bytes. A plugin contributes its complete `load` response. The cache
stores only the files needed for reads. It targets 256 MiB and evicts
older files by modification time. A blob filename is the SHA-256 of its full redacted
content. Its CAS address uses BLAKE3.

## Vault layout

The [path functions](../crates/tv-vault/src/cas.rs) and [metadata store](../crates/tv-daemon/src/cas_store.rs)
use these keys relative to the CAS root.

```text
<vault_dir>/
  vault.meta.json
  objects/{raw|sanitized}/<prefix2>/<blake3>.zst.age
  refs/<case_id>/rev-<N>.json.age
  proofs/<case_id>/rev-<N>.proof.json
```

- **Metadata** stores `format_version` as `"0.2"` and `hash_algorithm` as
  `"blake3"`. `raw_recipient` and `sanitized_recipient` are distinct public
  recipients. Initialization checks existing recipients against the local keys.
- **Objects** use the first two hexadecimal digits of the plaintext BLAKE3
  digest as `<prefix2>`. Each payload is compressed with zstd level 3 and
  encrypted for its domain. `distilled/` shares the sanitized domain. The
  default decompressed object limit is 128 MiB. OpenDAL ciphertext reads
  are capped at 256 MiB.
- **References** are JSON manifests encrypted directly with the sanitized
  recipient. `files_sha256` and `files_blake3` map the same logical paths
  to two different digests per file. The sanitized key holder can see
  source paths and raw artifact hashes in the manifest.
- **Primary verification proofs** are plaintext JSON containing `case_id`,
  `revision`, `snapshot_id`, `verified_files` and `verified_at`. Replication
  copies metadata, objects and the encrypted reference. The server returns
  a separate proof of the copy.

## Differences from the draft RFCs

The on-disk vault and policy paths match the synchronized RFC drafts. A few
future capabilities described in the drafts are not yet wired in the CLI:

- In the [OTF draft](../spec/RFC-0001-open-trajectory-format.md), `gc`
  currently requires `--dry-run` explicitly; OpenTelemetry export and
  configurable hard-escalation rules remain future work (extra regex patterns
  mask matching text).
- In the [CAS draft](../spec/RFC-0002-split-key-cas-vault.md), OS keychain
  storage, packed CLI uploads, SFTP CLI backend selection, and restic
  migration remain future work. The current CLI uses `0600` file identities,
  per-object filesystem storage, and mtime-based cache eviction.

## Server interfaces

The [router](../crates/tv-daemon/src/server.rs) exposes a public
`GET /healthz` and protects all routes below with Bearer authentication.

- `GET` and `PUT /v1/vault/meta` read or initialize vault metadata.
- `GET`, `HEAD` and `PUT /v1/objects/{domain}/{digest}` handle opaque objects
  in the `raw` or `sanitized` domain.
- `GET /v1/refs` lists case IDs and revisions. `GET` and
  `PUT /v1/refs/{case_id}/{revision}` transfer an encrypted reference.
- `PUT /v1/proofs/{case_id}/{revision}` stores proof bytes.
- `POST /v1/replicate/{case_id}/{revision}` needs a sanitized key and a
  configured secondary directory. The server verifies copied ciphertext.
- `/mcp` serves Streamable HTTP when a sanitized key and readable index were
  available at startup. The receiver can run without either. In that mode
  authenticated MCP requests receive HTTP 503.

The request body limits are 1 MiB for metadata, 256 MiB for object,
reference and proof uploads, and 4 MiB for MCP.

See [self-hosting](self-hosting.md) for deployment and
[privacy and data rights](privacy-and-data-rights.md) for policy enforcement.
