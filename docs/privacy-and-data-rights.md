# Privacy and data rights

This guide explains how TraceVault classifies sessions, enforces `vault_only` boundaries, redacts secrets, and gates dataset exports. Read it before collecting real sessions or configuring repository and vault-home policies.

> [!WARNING]
> **Understand these three limits before collecting real data:**
>
> 1. **Staging retains unredacted data locally.** Redaction protects derived views, and encryption protects CAS payloads — neither removes private data from the source client database or local staging directory.
> 2. **`exclude_paths` does not filter files yet.** The field is parsed and merged, but the collector does not filter source files with it. Do not rely on it for access control.
> 3. **Repository `allow_export` is not a lasting export veto.** `tracevault export` reads `<vault_home>/policy.toml`, not source repositories' `.archive-policy.toml`. Set `<vault_home>/policy.toml` explicitly and keep material you cannot archive out of your selected inputs.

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

| Field | Accepted values | Default | Rules & caveats |
| --- | --- | --- | --- |
| `schema_version` | `"0.2"`, `"0.1"` | `"0.2"` | Other versions are rejected. |
| `data_rights` | `own_open`, `own_private`, `client_nda` | `own_private` | Asserted ownership tier. `client_nda` unconditionally forces `secret`. |
| `default_sensitivity` | `normal`, `secret` | `normal` | Starting sensitivity before redaction escalation. |
| `allow_export` | `true`, `false` | `false` | Combining `true` with `client_nda` or `secret` is rejected as invalid. |
| `redact_extra_patterns` | Array of Rust regex strings | `[]` | Example: `['INTERNAL-[0-9]{6}']`. Masks matching text without auto-escalating sensitivity. |
| `exclude_paths` | Array of strings | `[]` | Reserved for future path exclusions; **not enforced** during collection. |

The [parser](../crates/tv-spec/src/policy.rs) rejects unknown fields, unsupported schema versions, and blank or NUL-containing array entries. Policy files must be regular files; symlinks at the policy file path are rejected.

## Classification resolution and the monotonic ratchet

```mermaid
flowchart TD
    cwd["Linked session working directories"] --> walk["Walk up at most 16 dirs (stop after .git)"]
    walk --> proj["Merge project .archive-policy.toml files (strictest wins)"]
    home["Vault home policy.toml"] --> combine["Monotonic combination"]
    proj --> combine
    prev["Existing indexed classification"] --> combine
    cli["Explicit CLI flags (--data-rights, --sensitivity)"] --> combine
    combine --> redact["Redaction gate (can raise sensitivity)"]
    redact --> final["Final classification (client_nda forces secret)"]
```

1. **Project lookup.** [Path resolution](../crates/tv-cli/src/paths.rs) inspects each distinct nonempty working directory recorded in the linked sessions. For each directory, it checks the starting path and walks up at most **16 directories**, stopping after checking the directory containing `.git`. A session with no working directory contributes no project policy.
2. **Multi-project merge.** [Collection](../crates/tv-cli/src/commands.rs) merges multiple discovered project policies by taking the strictest classification, requiring **all** policies to set `allow_export = true` for the merged flag to be true, and combining `redact_extra_patterns` and `exclude_paths`. The redactor receives patterns from both user and project policies.
3. **Monotonic combination.** The [packager](../crates/tv-adapters/src/packager.rs) combines the merged project classification, `<vault_home>/policy.toml`, any existing indexed classification, and explicit CLI flags. Values can only move right along each axis:

```text
data_rights:  own_open  <  own_private  <  client_nda
sensitivity:  normal    <  secret
```

- **Defaults:** With no policy file and no prior revision, a case defaults to `own_private` and `normal`. In that case, `--data-rights own-open` can set initial ownership.
- **CLI spelling:** CLI flags use hyphens (`own-open`, `own-private`, `client-nda`), whereas TOML policies use underscores (`own_open`, `own_private`, `client_nda`).
- **No downgrades:** Once a policy or prior revision applies, the strictest value wins. Neither `--sensitivity normal` nor a later edit to a policy file can downgrade a `secret` case on recollection. `client_nda` always forces `secret`, and redaction can raise sensitivity further.

> [!IMPORTANT]
> **Escalation is retroactive across indexed revisions, but TOML edits alone do nothing.** Recollecting an open case from a project marked `client_nda` escalates **all indexed revisions** of that case to `secret` when the index updates. Editing a `.toml` file alone does not rescan old data, rewrite encrypted CAS bundles, or revoke existing plaintext exports, proposal drafts, or separate index copies.

## Vault-only enforcement

Any case with `client_nda` rights **or** `secret` sensitivity is [`vault_only`](../crates/tv-spec/src/classification.rs). The CLI can still archive, verify, and replicate it, while every read, export, and improvement interface blocks access:

| Surface | Enforcement behavior | Operational caveat |
| --- | --- | --- |
| **SQLite & FTS5** ([`sqlite.rs`](../crates/tv-index/src/sqlite.rs)) | Raises the classification of prior revisions and removes the FTS5 entry in the same transaction; search queries also filter out restricted cases. | SQLite retains metadata and card rows; local `tracevault list` can still display case titles. |
| **Gateway, TUI & MCP** ([`gateway.rs`](../crates/tv-gateway/src/gateway.rs), [`mcp.rs`](../crates/tv-gateway/src/mcp.rs)) | `AgentReadGateway` checks effective case and revision rights before serving even a cached file. Denied reads trigger a cache purge attempt. Neither `search_cases` nor `read_case` exposes raw artifacts. | Shared across CLI `read`, TUI, stdio MCP, and daemon HTTP MCP. |
| **Dataset export** ([`exporter.rs`](../crates/tv-export/src/exporter.rs)) | Excludes restricted cases, checks rights before reading, and rechecks eligibility before publishing output. Explicitly selecting a prohibited case fails the export; bulk selection skips ineligible cases. | — |
| **Improvement** ([`cards.rs`](../crates/tv-improve/src/cards.rs)) | Reads searchable cards and excludes any case that has a restricted revision across clustering, proposal evidence, and holdout evaluation. | Draft files for permitted cases can still disclose case IDs or project details. |

> [!WARNING]
> **Index checks are not a cryptographic wall against key holders.** Anyone holding `keys/sanitized.agekey` and access to the CAS can decrypt sanitized objects directly without going through SQLite. Restrict key distribution and keep any server's `index.sqlite` snapshot up to date before tightening access.

## Redaction gate

The [redaction engine](../crates/tv-redact/src/engine.rs) runs before card distillation across event content, reasoning, titles, repository IDs, and branches. File paths, identifiers, and other metadata can still carry sensitive details, and the `raw/` artifact preserves the adapter's unredacted session export or source file bytes.

| Stage | Mechanism & limits | Replacement & escalation |
| --- | --- | --- |
| 1. Built-in rules | Aho-Corasick prefilter selects linear-time patterns covering provider tokens, age identities, JWTs, private keys, `Authorization` headers, credentials in URLs, and secret assignments in JSON or environment variables. Closed PEM private-key blocks enforce a `65,536`-byte body limit. | Masks matched secrets. An unclosed PEM private-key match outputs `[REDACTED:PRIVATE_KEY_UNCLOSED]` and **escalates sensitivity to `secret`**. |
| 2. Custom patterns | `redact_extra_patterns` from user and project policies; each Rust regex has a `1 MiB` compiled size limit (invalid patterns fail redactor creation). | Outputs `[REDACTED:CUSTOM_SECRET]`. Does **not** automatically raise sensitivity. |
| 3. Entropy check ([`entropy.rs`](../crates/tv-redact/src/entropy.rs)) | Evaluates tokens of `>= 32` characters containing uppercase, lowercase, and digits with Shannon entropy `>= 4.4` bits/byte. Exempts hexadecimal values, recognized placeholders, and safe paths. | Masks qualifying high-entropy tokens. |
| 4. Blob offload ([`blobs.rs`](../crates/tv-adapters/src/blobs.rs)) | Runs on redacted event content exceeding `8,192` UTF-8 bytes. Stores full redacted text separately under `sanitized/blobs/<sha256>.txt`. | Keeps the first `500` and last `500` characters, an offload marker, and a SHA-256 `blob_ref` in the event. |

Built-in rules use bounded scans and linear-time fixed-pattern searches exercised by the [regression suite](../crates/tv-redact/tests/redaction_suite.rs) against adversarial inputs; repeated matches and arbitrary custom regexes carry [different complexity bounds](https://docs.rs/regex/latest/regex/#iterating-over-matches).

> [!NOTE]
> **Detection can miss secrets.** Always review sanitized output before sharing it outside your trust boundary.

## Export authorization

The [export command](../crates/tv-cli/src/commands/export_cmd.rs) requires **both** a valid export grant and an explicit rights filter:

| Gate | Requirement | Behavior |
| --- | --- | --- |
| **Export grant** | `<vault_home>/policy.toml` or `--allow-export` | If `<vault_home>/policy.toml` exists, it **must** set `allow_export = true` — `--allow-export` cannot override `false`. If the file is absent, `--allow-export` grants permission for that single invocation. Export does **not** reload `.archive-policy.toml` from source repositories. |
| **Rights filter** | `--allow-rights` (required) | Accepts `own-open`, `own-private`, or both (repeated or comma-separated). An empty list or any list containing `client-nda` is rejected. Optionally pass `--case-id` (repeatable) to target specific cases. |

- **Verified latest revision only:** Export selects the latest revision of each matching case; complete `upload-and-verify` for that revision first.
- **Sanitized inputs only:** The exporter reads only sanitized cards and events. Offloaded blobs remain represented by their head/tail previews and `blob_ref` digests.
- **Six output [formats](../crates/tv-export/src/formats.rs):** Parquet, ATIF JSON array, and JSONL for SFT, DPO, RLVR, and SWE-bench.

> [!WARNING]
> **Exports are plaintext.** Output files are written unencrypted and can overwrite an existing regular file. Choose a private destination and try the [synthetic example](../README.md) before working with real sessions.
