# TraceVault

TraceVault is a local-first encrypted archive for coding-agent sessions. Collect
a session from T3, Codex, Claude Code, OpenCode or a [plugin](docs/plugin-protocol.md),
then find it with SQLite FTS5 and inspect the redacted timeline in a `ratatui`
terminal UI. Each collection creates a revision of a case.

The local CLI writes a split-key content-addressed store (CAS) over OpenDAL.
Raw artifacts and sanitized data use separate hybrid post-quantum `age::pq`
identities (ML-KEM-768 + X25519). The index, staging area and read cache are
local plaintext. **Staging includes unredacted source data.** Protect the entire
vault home and review the [privacy and data rights guide](docs/privacy-and-data-rights.md)
before collecting real sessions.

You can export eligible cases to Parquet, ATIF, SFT, DPO, RLVR or SWE-bench
formats. The Fix Ladder engine groups failure tags, drafts changes for human
review and measures coverage on held-out cases. Read-only MCP tools use
`rmcp` over stdio or Streamable HTTP through the optional self-hosted
`tracevaultd`.

## Build from source

Use Rust 1.95 or newer (edition 2024). Run these commands from the workspace
root in a Unix shell.

**Build the binaries in separate Cargo invocations.** Only `tv-cli` enables
`tv-vault/raw-custody`. A workspace release build or a single build selecting
both packages unifies their dependency features and can compile raw-key code
into `tracevaultd`. Check the [release isolation instructions](SECURITY.md)
before distributing either binary.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
export PATH="$PWD/target/release:$PATH"
```

## Quickstart with synthetic data

Use the [bundled T3 and Codex session](fixtures/t3-codex-basic/README.md)
in the same shell and workspace root as the build. The temporary home keeps
the example separate from your own archive. Close the shell when you finish
so later commands use your normal home.

```sh
demo=$(mktemp -d "${TMPDIR:-/tmp}/tracevault.XXXXXXXX")
export TRACEVAULT_HOME="${demo:?}/home"
tracevault init
tracevault collect --t3-thread t3:fixture-0001 \
  --t3-db fixtures/t3-codex-basic/inputs/t3/statev2.sqlite \
  --codex-dir fixtures/t3-codex-basic/inputs/codex \
  --data-rights own-open
case_id=2026-12-03_t3_c7407531
tracevault upload-and-verify "$case_id"
tracevault scrub "$case_id"
tracevault doctor
```

The example links two source artifacts and produces seven events and one
large text blob. Expect five verified objects. `upload-and-verify` writes
to the local filesystem vault and reads everything back. It requires no
server. `scrub` repeats the integrity check from the vault.

For real sessions, select one source with `--t3-thread`, `--codex-thread`,
`--claude-session` or `--opencode-session`, or supply the three plugin flags.
Use `tracevault collect --help` to see the source path overrides. Set the
rights for the actual data. The example's `own-open` is for the fixture.

### Find and inspect a case

```sh
tracevault search TLS --error-tag tuf_provenance_error
tracevault read "$case_id" --view card
tracevault read "$case_id" --view events --offset 0 --limit 5
tracevault tui
```

In the TUI, press `/` to search, Enter to return to navigation, Tab to
change views and `q` to quit. Search uses the local index. Reads use the
verified cache or fetch a sanitized object from the vault.

### Export and investigate failures

The fixture uses `own-open`. With no vault-home policy file, export requires
both an explicit grant and a list of allowed rights. The resulting file
contains plaintext. The one-case example lowers the clustering threshold
from two to one.

```sh
tracevault export --format parquet --output "$demo/cases.parquet" \
  --case-id "$case_id" --allow-rights own-open --allow-export
tracevault improve cluster --min-cases 1
tracevault improve propose --min-cases 1 --output-dir "$demo/drafts"
tracevault improve eval --min-cases 1 --holdout-ratio 20
```

Proposals are Markdown drafts. TraceVault never applies them. A single
case demonstrates the commands but cannot establish holdout performance.

### Copy and inspect retention

```sh
tracevault replicate "$case_id" --secondary-dir "$demo/secondary"
tracevault gc --dry-run --json
```

Replication verifies the copied ciphertext. For a real backup, choose
independent storage and keep recovery copies of the keys separately.
Garbage collection only reports candidates and blocking reasons. It cannot
delete source data.

### Connect an MCP client or start a receiver

Configure a local MCP client to launch the following command with the same
`TRACEVAULT_HOME`. It waits for MCP messages on stdio and exposes
`search_cases` and `read_case`.

```sh
tracevault mcp
```

For a separate, empty HTTP receiver, use a temporary token generated with
OpenSSL. This starts a foreground service on `127.0.0.1:8787`. Check
`GET /healthz` from another terminal and stop the process with Ctrl-C.

```sh
TRACEVAULTD_TOKEN="$(openssl rand -hex 32)" tracevaultd --vault-home "${demo:?}/receiver"
```

An empty receiver has no key or index, so `/mcp` is unavailable. See
[self-hosting](docs/self-hosting.md) for persistent authentication, sanitized
HTTP MCP and secondary storage. Never give the daemon the workstation home,
raw key or staging directory.

## Workspace

- [tv-spec](crates/tv-spec/src/lib.rs) defines trajectory types, rights, lifecycle and schemas.
- [tv-redact](crates/tv-redact/src/lib.rs) masks sensitive text and reports escalation.
- [tv-adapters](crates/tv-adapters/src/lib.rs) loads, links and stages sessions.
- [tv-vault](crates/tv-vault/src/lib.rs) encrypts, stores and verifies objects and revision references.
- [tv-index](crates/tv-index/src/lib.rs) manages SQLite, FTS5 and the verified cache.
- [tv-gateway](crates/tv-gateway/src/lib.rs) serves sanitized views and read-only MCP tools.
- [tv-export](crates/tv-export/src/lib.rs) writes datasets under an explicit rights filter.
- [tv-improve](crates/tv-improve/src/lib.rs) groups failure tags, drafts proposals and measures coverage.
- [tv-cli](crates/tv-cli/src/commands.rs) provides `tracevault`, including the TUI and stdio MCP.
- [tv-daemon](crates/tv-daemon/src/main.rs) provides `tracevaultd`, the HTTP receiver and MCP service.

## Further reading

- [Architecture and on-disk layout](docs/architecture.md)
- [Open Trajectory Format draft](spec/RFC-0001-open-trajectory-format.md) and [split-key CAS draft](spec/RFC-0002-split-key-cas-vault.md)
- [Contributing](CONTRIBUTING.md) and [changelog](CHANGELOG.md)
- [Apache License 2.0](LICENSE)
