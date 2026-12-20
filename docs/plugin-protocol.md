# Adapter plugin protocol

A plugin is an executable that returns session data on stdout. Implement
`discover` to enumerate sessions and `load <native_id>` to return one full
session. The [adapter](../crates/tv-adapters/src/plugin.rs) starts a new
process for each operation. It runs the executable directly, passes arguments
without a shell, connects stdin to the null device and captures stdout
and stderr.

**Only run trusted plugins.** They inherit the caller's environment, working
directory and operating system permissions. TraceVault provides no process
sandbox. Keep diagnostics on stderr and avoid printing credentials on either
stream.

## Finding and selecting a plugin

Name the executable `tracevault-adapter-<name>`. The name must match
`^[a-z0-9_-]{1,48}$`. On Unix the target must be a regular file with at
least one execute bit set. File metadata follows symlinks.

[Discovery](../crates/tv-cli/src/doctor.rs) scans directories in `PATH`
order, skipping unreadable entries and filenames that cannot be read as
UTF-8. It keeps the first valid executable per name and sorts the results
by name. `tracevault doctor` lists `plugin:<name>` without running the
executable or enumerating its sessions.

To try an installed `demo` adapter, inspect its two responses and then
collect the same synthetic session.

```sh
tracevault-adapter-demo discover
tracevault-adapter-demo load p1
tracevault collect --plugin-bin tracevault-adapter-demo \
  --plugin-name demo --plugin-session p1
```

[Collection](../crates/tv-cli/src/commands.rs) requires all three plugin
flags together and accepts only one source selector per invocation. It
calls `load` directly. `--plugin-bin` can name a program on `PATH` or give
an explicit path. The CLI validates `--plugin-name` independently of the
filename. Use a stable, distinct name and native ID because both contribute
to the [case ID](../crates/tv-adapters/src/linker.rs).

## `discover`

Return UTF-8 newline-delimited JSON (NDJSON), one object per nonblank line.
An empty stream means no sessions. A malformed record fails the whole call.

```jsonl
{"native_id":"p1","title":"Check parser output","updated_at":"2026-12-03T08:55:02Z"}
{"native_id":"p2","title":"Review logging","cwd":null}
```

Each object requires the string fields `native_id` and `title`. The
optional `cwd` is a path string or `null`. Omitted `updated_at` defaults to
the empty string and must be a string when supplied. Discovery does not
apply the ID checks used by `load`. Emit only IDs you can load.

## `load <native_id>`

The adapter passes the ID as one argument. An empty ID, a leading hyphen
or a NUL byte is rejected before execution. Return one UTF-8 JSON object
whose `native_id` exactly equals that argument. Pretty printing is allowed.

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

- **Required** fields are `native_id` and `title` as strings and `events`
  as an array of event objects. The decoder accepts an empty array.
- **Optional, non-null** strings `created_at` and `updated_at` default to
  `""`. `models` is an array of strings and defaults to `[]`.
- **Optional, nullable** strings are `cwd`, `repo_id`, `branch`,
  `base_commit`, `final_commit`, `outcome` and `source_path`. Missing or
  null `outcome` becomes `"success"`. Missing or null `source_path`
  becomes the executable path supplied to the adapter.

Use the actual session working directory for `cwd`. It determines where
TraceVault looks for a [project policy](privacy-and-data-rights.md). Use
consistent UTC timestamps with the same precision. The plugin decoder
accepts strings without parsing dates. Event ordering compares timestamp
strings, and a missing or malformed date prefix in `created_at` gives the
case ID a `1970-01-01` prefix.

### Event fields

Every event requires five strings. `span_id` identifies the span, `ts`
holds its timestamp and `content` carries its text. The other two use
[fixed values](../crates/tv-spec/src/trajectory.rs).

- **`actor`** accepts `user`, `assistant`, `tool` or `system`.
- **`type`** accepts `message`, `tool_call`, `tool_result`, `error` or `compaction`.

All other event fields are optional and nullable. `parent_span_id`,
`tool_name` and `reasoning` are strings. `exit_code` is a signed 32-bit
integer. `tokens` and `duration_ms` are unsigned 64-bit integers. The
adapter sets the source from the plugin name. The packager assigns case
and sequence information and handles redaction and blob references.

## Repository identifiers and raw bytes

The adapter [normalizes](../crates/tv-adapters/src/codex.rs) `repo_id`
from a remote URL or an SCP-style address. It trims surrounding whitespace
and discards an empty value or one containing internal whitespace or
control characters.

- A URL needs a host. The parser removes user information, rejects residual
  `@` characters and keeps the host and trimmed path without the trailing
  `.git`. Ports, queries and fragments are omitted. An empty path gives
  the host alone.
- `git@example.org:team/parser.git` and `example.org:team/parser.git`
  both become `example.org/team/parser`, as does the sample URL above.
  SCP-style hosts use ASCII letters, digits, dots and hyphens. The path
  must be nonempty and cannot contain whitespace, `@`, `?` or `#`.
- An unrecognized value, including bare `example.org/team/parser`, yields
  no repository ID. The session can still load.

The typed decoder ignores unknown fields. The **entire original load
response** remains in the raw artifact, including unknown fields and any
credentials present before normalization. Its storage kind is
`plugin_export` and its artifact ID is `<name>:<native_id>`. The staged
filename uses `<name>_<safe-id>.json`. The [ID sanitizer](../crates/tv-adapters/src/hash.rs)
keeps ASCII letters, digits, dots, underscores and hyphens, replaces runs
of other characters with an underscore, trims edge underscores and keeps
up to 96 characters. An empty result becomes `thread`.

## Process limits and failures

- **stdout** has a 32 MiB cap per invocation across the entire response.
  Exceeding it fails the operation, including for multi-line discovery.
- **stderr** capture stops at 64 KiB. A nonzero exit fails the operation
  and can include this trimmed diagnostic text with invalid UTF-8 replaced.
  Keep diagnostics short and free of private information.
- **Timeout** defaults to 30 seconds for the direct child. The adapter
  attempts to kill and wait for that child on timeout. Rust callers can
  change it with `PluginAdapter::with_timeout`. There is no CLI override.
  Ensure descendants close inherited pipes. The adapter joins its readers
  after the direct child exits.
