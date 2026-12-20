# RFC-0001: Open Trajectory Format (OTF)

- **Status:** Draft (Checkpoint 2 review)
- **Version:** `0.2.0` (backward-compatible with `0.1` golden fixtures)
- **Crate:** `tv-spec`
- **License:** Apache-2.0

## 1. Motivation

Coding-agent sessions are fragmented across client-specific SQLite databases, JSONL rollouts, and compressed logs (`T3`, `Codex`, `Claude Code`, `OpenCode`, `Cursor`, `agy`). OTF defines a single, versioned, provenance-preserving, legally auditable package format that serves three workloads without migrations:

1. **Local read-only engineering memory** (FTS5 search, TUI exploration, MCP read gateway).
2. **Provably lossless archival & safe disk garbage collection** (exact client artifact hashes, immutable revisions, strict verification gates).
3. **AI-lab trajectory datasets & recursive rule improvement** (span trees, git commits, outcome/correction signals, strict `data_rights` gating for Parquet/Arrow export and Fix Ladder proposals).

## 2. Entity Model

```text
1 Case -> 1..N Revision (immutable) -> 1..N Artifact
```

- **Case (`case_id`):** Stable logical task identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`), conventionally `<YYYY-MM-DD>_<primary_source>_<8-hex-digest>`.
- **Revision (`revision >= 1`):** Immutable snapshot of a Case. Resuming or appending to an existing session whose raw artifact hashes change produces `rev-(N+1)` rather than mutating `rev-N`.
- **Artifact (`artifact_id`):** Individual client source record (`t3:<thread_id>`, `codex:<uuid>`, etc.). Source artifacts are **never** merged destructively into one raw blob.
- **Link Confidence (`link_confidence`):** Stored **per revision**:
  - `exact`: Deterministic link via native provider session/thread reference (`strength = strong`).
  - `heuristic`: Correlated via normalized `cwd`, overlapping timestamps, and prompt similarity. **Hard-blocked from automatic disk cleanup.**

## 3. Three-Layer Case Bundle Layout

Logical relative layout under `cases/<case_id>/rev-<N>/`:

1. **`manifest.json`** — Authoritative metadata, provenance, signals, artifact hashes, and complete `files_sha256` / `files_blake3` integrity map.
2. **`raw/`** — Byte-exact exports or copies of each client `Artifact`. Encrypted under the **raw** vault key (RFC-0002). **Never** accessible to `Agent Read Gateway`, FTS5, MCP, or dataset exports.
3. **`sanitized/`** — The sole dialogue/trace layer readable by agents:
   - **`events.jsonl`** — Canonical trace stream (one JSON `EventSpan` per line).
   - **`blobs/<digest>.txt`** — Offloaded event payloads exceeding `8_192` UTF-8 bytes, created **strictly after** linear-time Redaction Gate (`O(n)`).
4. **`distilled/card.json`** — Deterministic structured summary (`CaseCard`: `goal`, `stack`, `what_worked`, `dead_ends`, `error_tags`, `verification_commands`, `metrics`). Derived exclusively from already-redacted events and metadata.

## 4. Canonical Trace Event (`EventSpan`)

Each line in `sanitized/events.jsonl` is a JSON object with:

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `case_id` | `string` | yes | Owning Case identifier |
| `seq` | `u64` (`>= 1`) | yes | 1-based monotonic sequence within revision |
| `span_id` | `string` | yes | Unique span identifier (`<source>:<native_item_id>`) |
| `parent_span_id` | `string \| null` | yes | Parent span (e.g., `tool_result` -> `tool_call`) |
| `ts` | `string` | yes | ISO-8601 UTC timestamp (empty string if source lacks time) |
| `source` | `string` | yes | Adapter name (`t3`, `codex`, `claude`, `opencode`, `cursor`, `agy`, external) |
| `actor` | `user \| assistant \| tool \| system` | yes | Event emitter role |
| `type` | `message \| tool_call \| tool_result \| error \| compaction` | yes | Canonical event kind |
| `tool_name` | `string \| null` | yes | Tool identifier when applicable |
| `exit_code` | `i32 \| null` | yes | Process/tool exit status when known |
| `tokens` | `u64 \| null` | yes | Token count if reported by source |
| `duration_ms` | `u64 \| null` | yes | Elapsed milliseconds if reported by source |
| `content` | `string` | yes | Redacted payload (or head/tail preview if offloaded; UTF-8/UTF-16 safe) |
| `blob_ref` | `string \| null` | yes | Lowercase 64-hex digest referencing `sanitized/blobs/<digest>.txt` |
| `reasoning` | `string \| null` | no | Optional redacted agent reasoning/scratchpad (maps cleanly to ATIF `steps[].reasoning`) |

OTF serves as TraceVault's lossless archive format and maps cleanly onto **ATIF** (`harbor-framework/harbor` `trajectory.json`) and OpenTelemetry GenAI (`gen_ai.*`) during export (`tv-export`).

## 5. Data Rights, Sensitivity, and Monotonic Ratcheting

Every Case and Revision carries two orthogonal classifications:

- **`data_rights`:** `own_open < own_private < client_nda`
- **`sensitivity`:** `normal < secret`

### Hard Policy Invariants
1. `data_rights = client_nda` **unconditionally forces** `sensitivity = secret`.
2. Any unredacted/unclosed private-key material or configured hard-escalating rule forces `sensitivity = secret`.
3. **Monotonic ratchet:** Classification can only move upward (`own_open -> own_private -> client_nda`, `normal -> secret`), never downward, across `cases`, **all** `revisions` of a Case, and every newly written `manifest.json`.
4. **Vault-only enforcement:** Any Case or Revision with `data_rights = client_nda` OR `sensitivity = secret` is `vault_only`:
   - Physically absent from FTS5 (`cases_fts`).
   - Refused by `read_case` before any cache or vault read.
   - Refused by `tv-export` (`Parquet`/Arrow) regardless of CLI flags.
   - Local cache entries purged immediately on escalation.

## 6. Project Archive Policy (`.archive-policy.toml`)

Repositories may ship a `.archive-policy.toml` file (or use `<vault_home>/policy.toml`, default `~/.local/share/tracevault/policy.toml`) to declare default data rights and redaction overrides before collection:

```toml
schema_version = "0.2"
data_rights = "own_private"       # own_open | own_private | client_nda
default_sensitivity = "normal"    # normal | secret
allow_export = false
redact_extra_patterns = []        # additional O(n) linear regex rules
exclude_paths = [".env*", "secrets/**"]
```

Precedence (strictest explicitly configured classification wins via monotonic ratchet; default `own_private / normal` applies only when no layer is specified):
`explicit CLI flag` ⊔ `repo .archive-policy.toml` ⊔ `user <vault_home>/policy.toml` ⊔ `existing DB classification` (fallback when all absent: `own_private / normal`).

## 7. Typestate Artifact Lifecycle (`ArtifactState`)

Artifacts advance strictly forward along a verified state machine enforced both at **compile time** (Rust typestate markers in `tv-spec::state`) and at **runtime** (SQLite `CHECK` constraints + transition guards):

```text
Discovered -> Collected -> Sanitized -> Distilled
  -> UploadedPrimary -> RestoredVerified -> ReplicatedSecondary
  -> CleanupEligible -> Quarantined -> Cleaned
```

### Mandatory Transition Gates
- `UploadedPrimary -> RestoredVerified`: requires cryptographic `RestoreProof` (100% hash match across `manifest.json` and every bundle file, zero symlinks in restored tree).
- `RestoredVerified -> ReplicatedSecondary`: requires `SecondaryReplicationProof` from a distinct storage backend.
- `ReplicatedSecondary -> CleanupEligible -> Quarantined -> Cleaned`:
  - strictly linear (every artifact enters `Quarantined` before `Cleaned`);
  - requires `link_confidence == LinkConfidence::Exact` on the artifact's **own revision** (`ExactLinkProof` bound to `(case_id, revision)`);
  - requires `SecondaryReplicationProof` bound to `(case_id, revision)` from a distinct secondary backend;
  - requires `NativeDeleteProof` bound to `artifact_id` with a verified native client delete method (`storage_kind != "sqlite_export"`);
  - `gc` defaults to `--dry-run` and refuses actual deletion unless all gates are satisfied.

## 8. Untrusted Data Framing

Every `read_case` response wraps `sanitized/` and `distilled/` content inside an explicit untrusted-data envelope:

```xml
<untrusted_case_data case_id="..." revision="..." view="..." redacted="true">
...
</untrusted_case_data>
```

Any literal `</untrusted_case_data>` sequence (case-insensitive, allowing whitespace) inside the payload is neutralized to `&lt;/untrusted_case_data>` before wrapping so prompt-injection attempts cannot close the boundary.

## 9. JSON Schema Generation

Authoritative JSON Schemas live under `spec/schemas/` and are generated directly from `tv-spec` Rust structs using `schemars`:
- `spec/schemas/case-manifest.schema.json`
- `spec/schemas/event-span.schema.json`
- `spec/schemas/case-card.schema.json`
- `spec/schemas/archive-policy.schema.json`

CI checks that committed schemas match `cargo run -p tv-spec --bin emit-schemas -- --check`.
