# Golden Fixture: `t3-codex-basic`

Anonymized, portable parity fixture for cross-implementation verification (Bun/TS v0.1 prototype -> Rust workspace).

- **Inputs (`inputs/`):**
  - `t3/statev2.sqlite`: minimal T3 v2 schema with 1 completed thread (`t3:fixture-0001`), strong `nativeThreadRef` to Codex `00000000-0000-4000-8000-000000000001`, synthetic OpenAI key in command output, and TLS/TUF failure diagnostics.
  - `codex/state_5.sqlite` + `codex/archived_sessions/rollout-...jsonl.zst`: minimal Codex metadata with embedded git credential URL (must be stripped to `github.com/acme/demo-repo`) and zstd-compressed rollout containing a > 8 KiB tool output with an embedded `postgres://` credential (must be redacted *before* blob offloading).
- **Expected (`expected/`):**
  - `manifest.json`: portable golden manifest (`case_id: 2026-12-03_t3_c7407531`, `link_confidence: exact`, `data_rights: own_open`, `sensitivity: normal`, `files_sha256`).
  - `events.jsonl`: chronologically merged, redacted canonical trace with blob preview reference.
  - `blobs/ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f.txt`: redacted offloaded blob.
  - `card.json`: deterministic distilled case card (`error_tags`, `what_worked`, `dead_ends`, `metrics`).
  - `redaction_counts.json`: exact redaction category counts (`OPENAI_KEY: 1`, `URL_CRED: 1`).

Contains zero real user data, machine paths, or live credentials.
