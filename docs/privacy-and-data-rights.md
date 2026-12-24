# Privacy and data rights

This guide explains how TraceVault classifies sessions, enforces path exclusions and `vault_only` boundaries, redacts secrets, and gates dataset exports. Read it before collecting real sessions or configuring repository and vault-home policies.

> [!WARNING]
> **Understand these two local storage boundaries before collecting real data:**
>
> 1. **Source databases and staging retain unredacted data locally.** Redaction protects derived views, and encryption protects CAS payloads — neither alters native client databases, and `staging/` keeps plaintext copies until you run `tracevault upload-and-verify --purge-staging`, `tracevault sync --upload --purge-staging`, or `tracevault purge-staging`.
> 2. **Path exclusions target workspaces and tool events, not `raw/` bytes or free-form prose.** When `exclude_paths` matches a linked session's `cwd`, collection is refused outright; when it matches a path inside a tool call/result/error, the sanitized event is replaced with `[REDACTED:EXCLUDED_PATH]` and sensitivity escalates to `secret`, but the encrypted `raw/` artifact still preserves the adapter's source payload.

## Policy files

Place `.archive-policy.toml` in a project repository for project-scoped rules, and `policy.toml` in the [vault home](architecture.md#workstation-layout) for user-wide defaults within that archive. Both follow the same [policy schema](../spec/schemas/archive-policy.schema.json).

```toml
schema_version = "0.2"
data_rights = "own_private"
default_sensitivity = "normal"
allow_export = false
redact_extra_patterns = []
exclude_paths = []
```

| Field | Accepted values | When omitted | Rules & caveats |
| --- | --- | --- | --- |
| `schema_version` | `"0.2"`, `"0.1"` | `"0.2"` | Other versions are rejected. |
| `data_rights` | `own_open`, `own_private`, `client_nda` | Unset (`None`) | Optional axis: omitting it does **not** inject `own_private` or silently veto `--data-rights own-open`. `client_nda` unconditionally forces `secret`. |
| `default_sensitivity` | `normal`, `secret` | Unset (`None`) | Optional axis: starting sensitivity before redaction or path-exclusion escalation. |
| `allow_export` | `true`, `false` | Unset (`None`) | Combining `true` with `client_nda` or `secret` is rejected. In `.archive-policy.toml`, omitting it does not veto export, while explicit `allow_export = false` persists a monotonic export veto on the manifest and index. In `<vault_home>/policy.toml`, omitting it stays **fail-closed** (`false`). |
| `redact_extra_patterns` | Array of Rust regex strings | `[]` | Example: `['INTERNAL-[0-9]{6}']`. Masks matching text (`[REDACTED:CUSTOM_SECRET]`) without auto-escalating sensitivity. |
| `exclude_paths` | Array of `globset` glob strings | `[]` | Relative globs match anywhere via `**/`. Refuses collection if a session `cwd` matches; replaces matching tool events with `[REDACTED:EXCLUDED_PATH]` and escalates sensitivity to `secret`. |
| `repo_rules` / `path_rules` | Array of rule tables (`<vault_home>/policy.toml` only) | `[]` | Monotonic overlays matched against normalized git remote IDs or working directories (including worktrees without `.archive-policy.toml`). `path_rules` accepts `/...`, `~/...`, or Windows forward-slash drive roots (`C:/...`); UNC/device paths and NTFS alternate data streams fail closed. Cannot set `allow_export = true`. Rejected inside `.archive-policy.toml`. |
| `unmatched_data_rights` | `"client_nda"` (`<vault_home>/policy.toml` only) | Unset (`None`) | Enables default-deny allowlist mode: every session that does not pass `allow_repos` or `allow_paths` is classified `client_nda` (`secret`, `allow_export = false`). Rejected inside `.archive-policy.toml` and rejected when combined with `data_rights = "client_nda"` or `default_sensitivity = "secret"`. |
| `allow_repos` | Array of `globset` globs (`<vault_home>/policy.toml` only) | `[]` | Requires `unmatched_data_rights = "client_nda"`. Each pattern must contain `<host>/<owner>/<repo...>` with no wildcards in `<host>` and no `.`/`..`/`\`; `*` does not cross `/`. Matched against all git remotes (not just `origin`). |
| `allow_paths` | Array of absolute `/`, `~/`, or `C:/` globs (`<vault_home>/policy.toml` only) | `[]` | Requires `unmatched_data_rights = "client_nda"`. Must include a literal directory narrower than root, drive root, and `$HOME`/`%USERPROFILE%` (and its ancestors) with forward slashes only and no `.`/`..`/`\`/UNC/ADS. Applies only when a session's `cwd` exists on a local disk with no git remotes and zero `..` segments; grants local searchable indexing only (retroactive `export` and `improve` both require an `allow_repos` match because plaintext `cwd` is not stored in SQLite). |

> [!TIP]
> **Prefer explicit repository IDs over `github.com/<owner>/*` when an account hosts client forks.** Git remote URLs in `.git/config` are local metadata; TraceVault inspects every `[remote "..."]` section (and fails closed on symlinks or malformed configs), and pairing `allow_repos` with `path_rules` protects client worktree directories even if they share a personal remote.

The [parser](../crates/tv-spec/src/policy.rs) rejects unknown fields, unsupported schema versions, and blank or NUL-containing array entries; [`exclusions.rs`](../crates/tv-adapters/src/packager/exclusions.rs) and `tracevault doctor` validate `exclude_paths` glob syntax. Policy files must be regular files; symlinks at the policy file path are rejected.

### How `exclude_paths` is enforced

During staging, [`exclusions.rs`](../crates/tv-adapters/src/packager/exclusions.rs) compiles every glob from both the merged project `.archive-policy.toml` and `<vault_home>/policy.toml` using `globset` (normalizing relative entries with a leading `**/`):

- **Excluded workspace (`cwd`):** Before redacting or staging anything, TraceVault checks every linked session's `cwd`. If any matches an excluded glob, collection aborts with an `ExcludedPath` error and writes nothing.
- **Excluded tool paths:** For `tool_call`, `tool_result`, and `error` events, TraceVault inspects JSON payloads, shell commands, unified/patch diffs, and `file:` URLs (resolving relative paths against the session `cwd`). Any matching tool event — and any child tool event sharing its `parent_span_id` — has its sanitized content replaced with `[REDACTED:EXCLUDED_PATH]` (clearing `reasoning`) and **escalates the case's sensitivity to `secret`**.

## Classification resolution and the monotonic ratchet

```mermaid
flowchart TD
    cwd["Linked session working directories"] --> walk["Walk up at most 16 dirs (stop after .git)"]
    walk --> proj["Merge project .archive-policy.toml files (explicit axes only)"]
    home["Vault home policy.toml"] --> combine["Monotonic combination"]
    proj --> combine
    prev["Existing indexed classification + allow_export"] --> combine
    cli["Explicit CLI flags (--data-rights, --sensitivity)"] --> combine
    combine --> gate["exclude_paths + Redaction gate (can raise sensitivity)"]
    gate --> final["Final classification + persisted allow_export"]
```

1. **Project lookup.** [Path resolution](../crates/tv-cli/src/paths.rs) inspects each distinct nonempty working directory recorded in the linked sessions. For each directory, it checks the starting path and walks up at most **16 directories**, stopping after checking the directory containing `.git`. A session with no working directory contributes no project policy.
2. **Multi-project merge.** [Collection](../crates/tv-cli/src/commands/collect_cmd.rs) merges multiple discovered project policies across their explicit (`Option`) axes: taking the strictest explicit `data_rights` and `default_sensitivity`, taking the minimum explicit `allow_export` (so any explicit `false` vetoes export while omitted fields stay neutral), and unioning `redact_extra_patterns` and `exclude_paths`. The redactor and path-exclusion matcher receive entries from both user and project policies.
3. **Monotonic combination.** The [packager](../crates/tv-adapters/src/packager.rs) combines explicit axes from project policies, `<vault_home>/policy.toml`, any existing indexed classification/export veto, and explicit CLI flags. Values can only move right along each axis:

```text
data_rights:   own_open  <  own_private  <  client_nda
sensitivity:   normal    <  secret
allow_export:  allowed   ->  vetoed (false)
```

- **Optional axes & defaults:** Because `data_rights`, `default_sensitivity`, and `allow_export` are optional in TOML, a `.archive-policy.toml` or `policy.toml` that sets only `redact_extra_patterns` or `exclude_paths` does **not** silently inject `own_private` or veto export. Only when every layer leaves an axis unset does a new case fall back to `own_private` and `normal`.
- **CLI spelling:** CLI flags use hyphens (`own-open`, `own-private`, `client-nda`), whereas TOML policies use underscores (`own_open`, `own_private`, `client_nda`).
- **No downgrades:** Once any policy, prior revision, or escalation applies, the strictest value wins. Neither `--sensitivity normal` nor editing a `.archive-policy.toml` later can downgrade a `secret` case or clear a persisted `allow_export = false` veto on recollection. `client_nda` always forces `secret`, and both unclosed PEM keys and excluded tool paths raise sensitivity to `secret`.

> [!IMPORTANT]
> **Escalation is retroactive across indexed revisions, but TOML edits alone do nothing.** Recollecting an open case from a project marked `client_nda` (or `allow_export = false`) updates **all indexed revisions** of that case when SQLite commits. Editing a `.toml` file alone does not rescan old data, rewrite encrypted CAS bundles, or revoke existing plaintext exports, proposal drafts, or separate index copies.

## Vault-only enforcement

Any case with `client_nda` rights **or** `secret` sensitivity is [`vault_only`](../crates/tv-spec/src/classification.rs). The CLI can still archive, verify, replicate, and purge staging for it, while every read, export, and improvement interface blocks access:

| Surface | Enforcement behavior | Operational caveat |
| --- | --- | --- |
| **SQLite & FTS5** ([`sqlite/mod.rs`](../crates/tv-index/src/sqlite/mod.rs), [`writer.rs`](../crates/tv-index/src/sqlite/writer.rs)) | On insert or monotonic ratchet to `vault_only`, blanks `title = "[vault_only]"`, `card_json = "{}"`, `error_tags_json = "[]"`, and `sanitized_excerpt = ""`, removes `cases_fts`, `case_fts_map`, and `case_error_tags` rows in the same transaction, and runs `PRAGMA secure_delete = ON` + `PRAGMA wal_checkpoint(TRUNCATE)`. | If an active reader pins the WAL during a ratchet, `pending_purges` retries the truncate checkpoint the next time the writable index opens. |
| **`tracevault list`** ([`query_cmd.rs`](../crates/tv-cli/src/commands/query_cmd.rs)) | Masks `vault_only` titles as `[vault_only]` and omits `repo_id` by default. | Pass `--include-vault-only` when the owner explicitly wants verified sanitized titles and `repo_id`s (reads directly without populating the read cache). |
| **Gateway, TUI & MCP** ([`gateway.rs`](../crates/tv-gateway/src/gateway.rs), [`mcp.rs`](../crates/tv-gateway/src/mcp.rs)) | `AgentReadGateway` checks effective case and revision rights before serving even a cached file, and purges the case's cache directory on denial. Neither `search_cases` nor `read_case` exposes raw artifacts. The TUI's GC tab ([`gc.rs`](../crates/tv-cli/src/gc.rs)) uses `visible_gc`, filtering out `vault_only` cases. | Shared across CLI `read`, TUI, stdio MCP, and daemon HTTP MCP. CLI `tracevault gc` still inspects all artifacts for the workstation owner. |
| **Dataset export** ([`exporter.rs`](../crates/tv-export/src/exporter.rs)) | Excludes `vault_only` and `allow_export = false` cases, checks rights before reading, and rechecks eligibility and digest bindings before publishing output. Explicit `--case-id` fails closed; bulk selection skips ineligible cases. | Also applies `<vault_home>/policy.toml` `repo_rules` and `unmatched_data_rights` retroactively (`repo_id = None` is vetoed under `unmatched_data_rights`). |
| **Improvement** ([`cards.rs`](../crates/tv-improve/src/cards.rs)) | Reads searchable cards through `SearchableCardSource`, excluding any case with a restricted revision across clustering, proposal evidence, and holdout evaluation; supports `--allow-rights` and `--repo` filters. | Also applies `<vault_home>/policy.toml` `repo_rules` and `unmatched_data_rights` retroactively in `tracevault improve` (`repo_id = None` is excluded under `unmatched_data_rights`; `allow_export = false` alone does not block `improve`). Draft files for permitted cases can still disclose case IDs or project details. |

> [!WARNING]
> **Index checks are not a cryptographic wall against key holders.** Anyone holding `keys/sanitized.agekey` and access to the CAS can decrypt sanitized objects directly without going through SQLite. Restrict key distribution, purge verified plaintext staging with `--purge-staging` / `tracevault purge-staging`, and refresh any server's `index.sqlite` snapshot promptly when tightening access.

## Redaction gate

The [redaction engine](../crates/tv-redact/src/engine.rs) runs before card distillation across event content, reasoning, tool names, titles, outcomes, repository IDs, branches, commits, and model names. An ASCII case-insensitive Aho-Corasick [prefilter](../crates/tv-redact/src/prefilter.rs) computes a bitmask of candidate rule groups in one pass so only triggered regexes execute, and clean text is returned via `Cow::Borrowed` without allocating.

| Stage | Mechanism & limits | Replacement & escalation |
| --- | --- | --- |
| 1. Built-in rules | Bitmask-prefiltered linear-time rules covering provider tokens (age secret keys, JWTs, Anthropic, OpenAI, GitHub, AWS access/secret keys, Google API/OAuth, Slack), PEM private keys (`65,536`-byte closed body limit), HTTP secret headers (`Authorization` with `Bearer`/`Basic`/`Token`/`ApiKey`, plus `X-API-Key`, `X-Auth-Token`, `access-token`, `client-secret`), hyphenated CLI flags (`--api-key`, `--token`, `--password`, `--passwd`, `--secret`, `--auth-token`, `--access-token`, `--client-secret`, ignoring `$VAR` references), `curl -u` / `--user` `user:password` values, URL credentials, and JSON / environment secret assignments (including JSON-serialized / escaped tool-call strings). | Masks matched secrets (`[REDACTED:<KIND>]`). An unclosed PEM private-key match outputs `[REDACTED:PRIVATE_KEY_UNCLOSED]` and **escalates sensitivity to `secret`**. |
| 2. Custom patterns | `redact_extra_patterns` from user and project policies; each Rust regex has a `1 MiB` compiled size limit (invalid patterns fail redactor creation). | Outputs `[REDACTED:CUSTOM_SECRET]`. Does **not** automatically raise sensitivity. |
| 3. Entropy & 64-hex check ([`entropy.rs`](../crates/tv-redact/src/entropy.rs)) | Evaluates tokens of `>= 32` characters containing uppercase, lowercase, and digits with Shannon entropy `>= 4.4` bits/byte. Also masks **unlabeled 64-character hex secrets** unless preceded by an explicit digest context (`sha256`, `sha-256`, `blake3`, `digest`, `blob_ref`, `commit`, `revision`, `checksum`, `tree`, `parent`, `git rev-parse HEAD`) or inside stored blob/object paths (`blobs/`, `objects/raw/`, `objects/sanitized/`). Exempts `7–40` char git hex SHAs, `[REDACTED:...]` placeholders, and safe Unix paths. | Outputs `[REDACTED:HIGH_ENTROPY]`. |
| 4. Blob offload ([`blobs.rs`](../crates/tv-adapters/src/blobs.rs)) | Runs on redacted event content exceeding `8,192` UTF-8 bytes. Stores full redacted text separately under `sanitized/blobs/<sha256>.txt`. | Keeps the first `500` and last `500` characters, an offload marker, and a SHA-256 `blob_ref` in the event. |

Built-in rules use bounded scans and linear-time fixed-pattern searches exercised by the [regression suite](../crates/tv-redact/tests/redaction_suite.rs) against adversarial inputs; repeated matches and arbitrary custom regexes carry [different complexity bounds](https://docs.rs/regex/latest/regex/#iterating-over-matches).

> [!NOTE]
> **Detection can miss secrets.** Always review sanitized output before sharing it outside your trust boundary.

## Export authorization

The [export command](../crates/tv-cli/src/commands/export_cmd.rs) enforces **three** independent gates before writing a single byte:

| Gate | Requirement | Behavior |
| --- | --- | --- |
| **Vault-home grant** | `<vault_home>/policy.toml` or `--allow-export` | If `<vault_home>/policy.toml` exists, it **must** explicitly set `allow_export = true` (omitting `allow_export` fails closed and `--allow-export` cannot override it). If `policy.toml` is absent, `--allow-export` grants permission for that invocation. |
| **Persisted repo veto** | `cases.allow_export` / `revisions.allow_export` | Any case whose `.archive-policy.toml` (or prior revision) set `allow_export = false` is permanently ineligible for export — even when `<vault_home>/policy.toml` sets `allow_export = true`. |
| **Rights & verification gate** | `--allow-rights` (required) + `RestoredVerified` (or later) | Accepts `own-open`, `own-private`, or both (`client-nda` and empty lists are rejected). Selects each case's `latest_verified_revision` (requiring `verified_at` and state `RestoredVerified` or beyond). Bulk exports skip unverified, vetoed, or restricted cases (`skipped_cases`); explicit `--case-id` exports fail with `UnverifiedRevision`, `CaseNotFound`, or `RightsViolation`. |

- **Post-write recheck & atomic publish:** The [exporter](../crates/tv-export/src/exporter.rs) streams output to a temporary file in the destination directory, syncs it, re-verifies every exported case's current rights, `allow_export`, and verified revision digests against SQLite, and only then persists the file atomically.
- **Sanitized inputs only:** The exporter reads only sanitized cards and events. Offloaded blobs remain represented by their head/tail previews and `blob_ref` digests.
- **Six output [formats](../crates/tv-export/src/formats.rs):**
  - **`parquet`** ([`parquet_writer.rs`](../crates/tv-export/src/parquet_writer.rs)): ZSTD-compressed Apache Parquet with bounded row groups (flushed at `4,096` rows or `~8 MiB` per row group).
  - **`atif`**: Valid JSON array of trajectories, each pinned to exact `schema_version: "ATIF-v1.6"` with per-step `reasoning`.
  - **`dpo`**: Non-degenerate JSONL preference pairs — cases lacking non-blank `what_worked` (`chosen`) or `dead_ends` (`rejected`) are skipped and counted in `skipped_cases`.
  - **`sft`**, **`rlvr`**, **`swe-bench`**: JSON Lines tailored for supervised fine-tuning, verifiable-reward RL, and SWE-bench workflows.

> [!WARNING]
> **Exports are plaintext.** Output files are written unencrypted and can overwrite an existing regular file. Choose a private destination and try the [synthetic example](../README.md) before working with real sessions.
