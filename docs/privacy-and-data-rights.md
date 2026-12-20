# Privacy and data rights

Decide whether you have permission to archive a session before collecting it.
TraceVault stages unredacted source artifacts locally. Redaction protects derived
views, and encryption protects stored payloads in the CAS. Neither operation
removes private data from the source database or the staging directory.

**Two limits matter before collection.** `exclude_paths` is parsed and
merged, but the collector does not filter source files with it. Repository
`allow_export` is not a lasting export veto. Set the vault-home policy
explicitly and keep material you cannot archive out of the selected inputs.

## Policy files

Place `.archive-policy.toml` in the project and `policy.toml` in the
[vault home](architecture.md) for user-wide defaults within that archive.
Both use the same [policy schema](../spec/schemas/archive-policy.schema.json).
The following example spells out the defaults.

```toml
schema_version = "0.2"
data_rights = "own_private"
default_sensitivity = "normal"
allow_export = false
redact_extra_patterns = []
exclude_paths = []
```

- **`schema_version`** accepts the strings `"0.2"` and `"0.1"`.
- **`data_rights`** accepts `own_open`, `own_private` or `client_nda`.
  These describe the rights you assert over the data.
- **`default_sensitivity`** accepts `normal` or `secret`.
  `client_nda` always forces `secret`.
- **`allow_export`** is a Boolean. A policy that combines `true` with
  `client_nda` or `secret` is invalid.
- **`redact_extra_patterns`** is an array of Rust regular expressions.
  For example, `['INTERNAL-[0-9]{6}']` masks matching identifiers.
- **`exclude_paths`** is an array of strings reserved for path exclusions.
  Do not rely on it for access control.

The [parser](../crates/tv-spec/src/policy.rs) rejects unknown fields,
unsupported versions and blank or NUL-containing array entries. Policy
files must be regular files. Symlinks at the policy file path are rejected.

## How collection resolves a classification

1. [Look up](../crates/tv-cli/src/paths.rs) the nearest project policy from
   each distinct nonempty working directory recorded in the linked sessions.
   Check the starting directory and walk up, checking at most 16 directories.
   Stop after checking the directory containing `.git`. A session without
   a working directory contributes no project policy.
2. [Merge linked projects](../crates/tv-cli/src/commands.rs) by taking the
   strictest classification, requiring all policies to allow export for the
   merged flag and combining pattern and exclusion lists. The redactor
   receives patterns from the user and project policies.
3. [Combine](../crates/tv-adapters/src/packager.rs) the project classification,
   `<vault_home>/policy.toml`, any existing indexed classification and the
   explicit CLI choices. A value can only move to the right in either order.

```text
data_rights   own_open < own_private < client_nda
sensitivity   normal   < secret
```

With no policy and no prior revision, the default is `own_private` and
`normal`. In that case `--data-rights own-open` can set initial ownership.
CLI values use hyphens (`own-open`, `own-private`, `client-nda`). With
a policy or prior revision, the strictest applicable value wins. Neither
`--sensitivity normal` nor a later edit to a policy can downgrade a secret
case on recollection. Redaction can raise sensitivity further.

For example, collecting an open case again from a project marked
`client_nda` makes **all indexed revisions** secret. This monotonic change
takes effect when the index is updated. Editing a TOML file alone does not
rescan old data, rewrite encrypted bundles or revoke existing plaintext
exports, drafts or independent index copies.

## What vault-only means

A case with `client_nda` rights **or** `secret` sensitivity is
[`vault_only`](../crates/tv-spec/src/classification.rs). The CLI can still
archive, verify and replicate it.

- **SQLite and FTS5.** The [index](../crates/tv-index/src/sqlite.rs) raises
  the classification of prior revisions and removes the FTS5 entry in the
  same transaction. Search also filters restricted cases. The database
  retains metadata and card data. Local `tracevault list` can show titles.
- **Gateway and MCP.** [AgentReadGateway](../crates/tv-gateway/src/gateway.rs)
  checks effective case and revision rights before serving even a cached
  payload. Restricted reads are refused and trigger a cache purge attempt.
  The TUI and [MCP tools](../crates/tv-gateway/src/mcp.rs) use the same
  gateway. Neither `search_cases` nor `read_case` gives agents raw access.
- **Datasets.** [tv-export](../crates/tv-export/src/exporter.rs) excludes
  restricted cases, checks rights before reading and rechecks eligibility
  before publishing output. Explicitly selecting a prohibited case fails
  the export. Bulk selection skips ineligible cases.
- **Improvement.** [tv-improve](../crates/tv-improve/src/cards.rs) reads
  searchable cards and excludes a case with any restricted revision.
  Clustering, proposal evidence and holdout evaluation use these permitted
  cases. Draft files can still disclose case IDs or project details.

These checks apply through TraceVault's interfaces. A person holding the
sanitized identity and CAS can decrypt sanitized objects independently of
the index. Restrict key access and keep a server's index current.

## Redaction gate

The [engine](../crates/tv-redact/src/engine.rs) processes event content,
reasoning, titles, repository IDs and branches before distillation. Paths,
identifiers and other metadata can still be sensitive. The raw artifact
keeps the adapter's unredacted session export or file bytes.

1. An Aho-Corasick prefilter selects a group of candidate rules. Built-in checks
   cover provider tokens, age identities, JWTs, private keys, authorization
   headers, credentials in URLs and secret assignments in JSON or the
   environment. Closed private-key blocks have a 65,536-byte body limit.
   An unclosed private-key match produces `[REDACTED:PRIVATE_KEY_UNCLOSED]`
   and raises sensitivity to `secret`.
2. Each additional expression has a 1 MiB compiled size limit. Invalid
   expressions fail redactor creation. A custom match produces
   `[REDACTED:CUSTOM_SECRET]` and does not by itself raise sensitivity.
3. The [entropy check](../crates/tv-redact/src/entropy.rs) considers tokens
   of at least 32 characters containing uppercase letters, lowercase
   letters and digits, with entropy of at least 4.4 bits per byte. It
   exempts hexadecimal values, recognized placeholders and safe paths.
4. [Blob offload](../crates/tv-adapters/src/blobs.rs) runs on the redacted
   event content. Above 8,192 UTF-8 bytes, it stores the full redacted
   text separately and keeps the first and last 500 characters, an
   offload marker and a SHA-256 `blob_ref` in the event.

The built-in rules use bounded scans and linear-time searches for fixed
patterns. The [regression suite](../crates/tv-redact/tests/redaction_suite.rs)
exercises adversarial inputs. Repeated matches and arbitrary custom
patterns have [different complexity bounds](https://docs.rs/regex/latest/regex/#iterating-over-matches).
Review sanitized data before sharing it. Detection can miss secrets.

## Authorize an export

The [export command](../crates/tv-cli/src/commands/export_cmd.rs) requires
both an export grant and an explicit rights filter.

- If `<vault_home>/policy.toml` exists, it must grant `allow_export = true`.
  `--allow-export` cannot override a denial. If the file is absent, pass
  `--allow-export` to grant permission for that invocation. Export does
  not reload `.archive-policy.toml` from source repositories.
- Use `--allow-rights own-open`, `--allow-rights own-private` or both,
  repeated or comma-separated. An empty list or one containing `client-nda`
  is rejected. Add `--case-id` for each case to include.

Export selects the latest revision of each matching case. Complete
`upload-and-verify` for that revision first. The exporter reads only its
sanitized card and events. Offloaded content stays represented by previews
and references in the source events. [Writers](../crates/tv-export/src/formats.rs) produce Parquet,
an ATIF JSON array, or JSON Lines for SFT, DPO, RLVR and SWE-bench.
Choose a private destination. The output is plaintext and can replace an
existing regular file. See the [synthetic example](../README.md) before
working with real sessions.
