# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The Rust workspace is in development. Entries under Unreleased describe
changes since the archived TypeScript prototype.

## [Unreleased]

The current [workspace version](Cargo.toml) is `0.2.0-dev`.

### Added

- **Stage 1** introduced the [Open Trajectory Format](spec/RFC-0001-open-trajectory-format.md)
  and [split-key CAS](spec/RFC-0002-split-key-cas-vault.md) drafts, a Rust
  2024 workspace and generated schemas for events, case cards, manifests
  and archive policies.
- **Stage 2, Milestone 1** implemented the Rust core. Native adapters for
  T3, Codex, Claude Code and OpenCode and a [plugin interface](docs/plugin-protocol.md)
  feed a shared redaction and staging pipeline. The CLI supports encrypted
  upload, restore verification, scrubbing, SQLite FTS5 search, sanitized
  reads, a terminal UI, stdio MCP and dry-run garbage collection.
- **Stage 3, Milestone 2** added [tv-export](crates/tv-export/src/lib.rs)
  for rights-filtered datasets and [tv-improve](crates/tv-improve/src/lib.rs)
  for failure clusters, Fix Ladder drafts and holdout evaluation.
  [tv-daemon](crates/tv-daemon/src/main.rs) provides authenticated HTTP
  storage, secondary replication and Streamable HTTP MCP. The CLI gained
  `export`, `improve` and `replicate`.
- **Stage 4** added [contributor guidance](CONTRIBUTING.md), public
  [architecture](docs/architecture.md) and [privacy](docs/privacy-and-data-rights.md)
  documentation, [CI](.github/workflows/ci.yml) and [release workflows](.github/workflows/release.yml).
  [Self-hosting](docs/self-hosting.md) includes a [container image definition](deploy/Dockerfile),
  [Compose configuration](deploy/docker-compose.yml) and [systemd unit](deploy/tracevaultd.service).

### Changed

- The Rust implementation uses an OpenDAL content-addressed vault with
  independent raw and sanitized age identities. The default CLI home is
  `~/.local/share/tracevault`.

### Security

- [Release checks](SECURITY.md) build the CLI and daemon separately and
  inspect the daemon for raw-key symbols and strings. The server can
  receive encrypted objects without either private identity.

## [0.1.0-ts-prototype] - 2026-12-19

### Added

- The archived `v0.1.0-ts-prototype` tag preserves the TypeScript and Bun
  prototype with linked T3 and Codex collection, restic-backed storage,
  FTS5 search, an OpenTUI browser and read-only stdio MCP.
