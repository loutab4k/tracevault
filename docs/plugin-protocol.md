# Adapter plugin protocol

Write a standalone executable plugin to ingest coding-agent sessions from any custom tool into TraceVault. Read this guide when implementing a plugin adapter or wiring one into `tracevault discover`, `tracevault sync`, or `tracevault collect`.

> [!WARNING]
> **Only run trusted plugins.** TraceVault provides no OS process sandbox yet (planned post-v0.2 in the [roadmap](roadmap.md)): plugins inherit the caller's environment, working directory, and operating system permissions. Keep diagnostics on stderr and never print credentials on either stream.

The [plugin adapter](../crates/tv-adapters/src/plugin.rs) spawns a fresh process per operation directly without a shell, connects stdin to `/dev/null`, and captures stdout and stderr. For a complete working reference, inspect the shipped sample plugin [`examples/plugins/tracevault-adapter-sample`](../examples/plugins/tracevault-adapter-sample).

## Protocol overview

| Subcommand | Purpose | Stdout format | Invoked by |
| --- | --- | --- | --- |
| `discover` | Enumerate available sessions | UTF-8 NDJSON (one object per nonblank line) | `tracevault discover`, `tracevault sync`, and `SourceAdapter::discover` |
| `load <native_id>` | Return one complete session | Single UTF-8 JSON object | `tracevault collect`, `tracevault sync`, and `SourceAdapter::load_session` |

## Discovery and selection

Name the executable `tracevault-adapter-<name>` (on Windows, `tracevault-adapter-<name>.exe`, `.cmd`, or `.bat`; `.exe` is recommended and takes priority over `.cmd`/`.bat`), where `<name>` matches `^[a-z0-9_-]{1,48}$`. The CLI reserves `t3`, `codex`, `claude`, `opencode`, `gemini-cli`, and `zed` for built-in adapters. On Unix, the target must be a regular file with at least one execute bit set; on Windows, only `.exe`/`.cmd`/`.bat` files in absolute local-disk `PATH` entries are discovered. File metadata follows symlinks.

- **PATH auto-discovery:** [`discover_plugin_adapters`](../crates/tv-adapters/src/plugin.rs) scans directories in `PATH` order, skipping unreadable entries and non-UTF-8 filenames, keeping the first valid executable per name, and sorting results by name.
- **Health check (`tracevault doctor`):** [Doctor](../crates/tv-cli/src/doctor.rs) skips reserved names and lists other plugins as `plugin:<name>` without executing them or enumerating their sessions.
- **Batch discovery & sync:** [`tracevault discover`](../crates/tv-cli/src/commands/discover_cmd.rs) and [`tracevault sync`](../crates/tv-cli/src/commands/sync_cmd.rs) automatically discover non-reserved `tracevault-adapter-*` executables on `PATH` (pass `--source plugin` to target plugins alone). `discover` runs `<plugin> discover`, while `sync` discovers and loads new or updated sessions via `<plugin> load <native_id>`.
- **Single-session collection:** Try the shipped sample plugin directly or place it on `PATH`:

```sh
examples/plugins/tracevault-adapter-sample discover
examples/plugins/tracevault-adapter-sample load sample-001
tracevault collect \
  --plugin-bin examples/plugins/tracevault-adapter-sample \
  --plugin-name sample \
  --plugin-session sample-001
```

[Collection](../crates/tv-cli/src/commands/collect_cmd.rs) enforces these rules:

- `--plugin-bin`, `--plugin-name`, and `--plugin-session` are **all three required together**, and only one source selector is allowed per invocation.
- Collection invokes `load <native_id>` directly (it does not call `discover`).
- `--plugin-bin` accepts either a program name on `PATH` or an explicit path.
- `--plugin-name` must match `^[a-z0-9_-]{1,48}$` independently of the binary filename. The same reserved names apply to explicit collection.

> [!TIP]
> Use a stable, distinct `--plugin-name` and `native_id`—both contribute to the [case ID](../crates/tv-adapters/src/linker.rs).

## `discover`

Write UTF-8 newline-delimited JSON (NDJSON) to stdout, one object per nonblank line. An empty stream means zero sessions; any malformed record fails the entire call.

```jsonl
{"native_id":"p1","title":"Check parser output","updated_at":"2026-12-03T08:55:02Z"}
{"native_id":"p2","title":"Review logging","cwd":null}
```

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `native_id` | `string` | Yes | Session identifier (`1–256` bytes from `[A-Za-z0-9._:@+-]`, not starting with `-` or `/`). Enforced in both `discover` and `load`. |
| `title` | `string` | Yes | Session title. |
| `cwd` | `string \| null` | No | Working directory path string or `null`. |
| `updated_at` | `string` | No | Defaults to `""` when omitted; must be a string (not `null`) when supplied. |

## `load <native_id>`

The adapter passes `<native_id>` as a single argument and enforces the strict `[A-Za-z0-9._:@+-]` allowlist (`1–256` bytes, no leading `-` or `/`) before spawning the executable.

Return one UTF-8 JSON object (compact or pretty-printed) whose `native_id` exactly equals that argument:

```json
{
  "native_id": "p1",
  "title": "Check parser output",
  "repo_id": "https://example.org/team/parser.git",
  "created_at": "2026-12-03T08:55:00Z",
  "updated_at": "2026-12-03T08:55:02Z",
  "events": [
    {
      "span_id": "s1",
      "ts": "2026-12-03T08:55:00Z",
      "actor": "user",
      "type": "message",
      "content": "Check the parser output."
    },
    {
      "span_id": "s2",
      "parent_span_id": "s1",
      "ts": "2026-12-03T08:55:02Z",
      "actor": "tool",
      "type": "tool_result",
      "tool_name": "parser",
      "exit_code": 0,
      "duration_ms": 32,
      "content": "Two records parsed."
    }
  ]
}
```

### Session fields

| Field | Type | Requirement | Default / behavior |
| --- | --- | --- | --- |
| `native_id` | `string` | Required | Must exactly equal the `<native_id>` argument. |
| `title` | `string` | Required | Session title. |
| `events` | `array<Event>` | Required | Array of event objects (empty array `[]` is accepted). |
| `created_at` | `string` | Optional, non-null | Defaults to `""`. |
| `updated_at` | `string` | Optional, non-null | Defaults to `""`. |
| `models` | `array<string>` | Optional, non-null | Defaults to `[]`. |
| `cwd` | `string \| null` | Optional, nullable | Working directory path. |
| `repo_id` | `string \| null` | Optional, nullable | Remote URL or SCP-style address (normalized below). |
| `branch` | `string \| null` | Optional, nullable | Git branch name. |
| `base_commit` | `string \| null` | Optional, nullable | Starting commit hash. |
| `final_commit` | `string \| null` | Optional, nullable | Ending commit hash. |
| `outcome` | `string \| null` | Optional, nullable | Missing or `null` becomes `"success"`. |
| `source_path` | `string \| null` | Optional, nullable | Missing or `null` becomes the executable path supplied to the adapter. |

> [!NOTE]
> - **Project policy lookup:** Set `cwd` to the session's actual working directory—TraceVault uses it to walk for a [project policy](privacy-and-data-rights.md) and enforce `exclude_paths`.
> - **UTC timestamps:** Emit consistent RFC 3339 UTC timestamps with uniform precision. The plugin decoder accepts timestamp strings without rejecting unknown layouts; event ordering parses RFC 3339 timestamps into UTC instants (sorting chronologically even across mixed fractional-second precisions or offsets), and a missing or malformed date prefix in `created_at` gives the case ID a `1970-01-01` prefix.

### Event fields

| Field | Type | Requirement | Allowed values / notes |
| --- | --- | --- | --- |
| `span_id` | `string` | Required | Span identifier within the session. |
| `ts` | `string` | Required | Event timestamp string (UTC, uniform precision). |
| `actor` | `string` | Required | [Fixed enum](../crates/tv-spec/src/trajectory.rs): `user`, `assistant`, `tool`, or `system`. |
| `type` | `string` | Required | [Fixed enum](../crates/tv-spec/src/trajectory.rs): `message`, `tool_call`, `tool_result`, `error`, or `compaction`. |
| `content` | `string` | Required | Event text content. |
| `parent_span_id` | `string \| null` | Optional, nullable | Parent span identifier. |
| `tool_name` | `string \| null` | Optional, nullable | Invoked tool name. |
| `exit_code` | `i32 \| null` | Optional, nullable | Signed 32-bit integer. |
| `tokens` | `u64 \| null` | Optional, nullable | Unsigned 64-bit integer. |
| `duration_ms` | `u64 \| null` | Optional, nullable | Unsigned 64-bit integer. |
| `reasoning` | `string \| null` | Optional, nullable | Model reasoning text. |

The adapter sets `source` from the plugin name. The packager assigns case and sequence information and handles path exclusions, redaction, and blob references.

## Repository identifiers and raw artifacts

### `repo_id` normalization

The adapter [normalizes](../crates/tv-adapters/src/codex.rs) `repo_id` from a remote URL or an SCP-style address. It trims surrounding whitespace and discards empty values or any value containing internal whitespace or control characters.

- **URLs** (such as `https://example.org/team/parser.git`) must include a host. The parser strips userinfo, rejects residual `@` characters, drops ports, queries, and fragments, and keeps the host plus trimmed path without a trailing `.git` (an empty path yields the host alone).
- **SCP-style addresses** (`git@example.org:team/parser.git` and `example.org:team/parser.git`) both normalize to `example.org/team/parser`, matching the URL above. Hosts allow ASCII letters, digits, dots, and hyphens; the path must be nonempty and cannot contain whitespace, `@`, `?`, or `#`.
- **Unrecognized values** (including bare `example.org/team/parser`) yield no repository ID, and the session still loads.

### Raw artifact retention

> [!IMPORTANT]
> The typed decoder ignores unknown JSON fields, but TraceVault keeps the **entire original `load` response** in the raw artifact—including unknown fields and any credentials present before normalization.

| Property | Value / rule |
| --- | --- |
| **Storage kind** | `plugin_export` |
| **Artifact ID** | `<name>:<native_id>` |
| **Staged filename** | `<name>_<safe-id>.json` |
| **ID sanitizer** | [`safe_id_part`](../crates/tv-adapters/src/hash.rs): keeps ASCII letters, digits, dots, underscores, and hyphens; replaces runs of other characters with `_`; trims leading/trailing `_`; keeps at most 96 characters; falls back to `thread` if empty. |

## Process limits and failures

| Constraint | Limit / default | Behavior |
| --- | --- | --- |
| **stdout** | `32 MiB` per invocation | Hard cap across the entire response. Exceeding it terminates the plugin and fails the call, including for multi-line `discover` output. |
| **stderr** | `64 KiB` captured | Capture stops at `64 KiB`. A nonzero exit fails the call; the CLI replaces raw plugin error text with a generic diagnostic so stderr cannot leak sensitive input. Keep diagnostics concise and free of private information. |
| **Timeout & process groups** | `30 seconds` (default) | On Unix, each plugin runs in its own process group (`process_group(0)`). Stdout and stderr are received over channels with `recv_timeout` against a single overall deadline, so even a fast-exiting child whose background descendant keeps pipes open cannot hang the adapter. On timeout or error, the adapter sends `SIGKILL` to the entire Unix process group (`kill -KILL -- -<pid>`), or on Windows invokes `taskkill.exe /T /F /PID <pid>` from `SystemRoot\System32`, then kills and reaps the direct child. Rust callers can override the deadline via `PluginAdapter::with_timeout`; there is no CLI override. |

> [!NOTE]
> Even with process-group cleanup on timeout, well-behaved plugins should still close inherited pipes or avoid leaving detached background descendants so `discover` and `load` finish promptly without waiting for the 30-second deadline.
