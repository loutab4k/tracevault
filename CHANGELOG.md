# Changelog

All notable changes to TraceVault are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The Rust workspace is currently in pre-release development (`0.2.0-dev`).

## [Unreleased]

Current [workspace version](Cargo.toml): `0.2.0-dev`.

### Added

- **Specifications and schemas (`tv-spec`)** — [Open Trajectory Format (RFC-0001)](spec/RFC-0001-open-trajectory-format.md) and [Split-Key CAS Vault (RFC-0002)](spec/RFC-0002-split-key-cas-vault.md) drafts, Rust 2024 10-crate workspace, and generated JSON Schemas for manifests, cards, events, and archive policies.
- **Core archive, search, TUI, and stdio MCP (`tv-redact`, `tv-adapters`, `tv-vault`, `tv-index`, `tv-gateway`, `tv-cli`)** — Read-only native adapters for T3, Codex, Claude Code, and OpenCode plus an executable [plugin protocol](docs/plugin-protocol.md); linear-time redaction gate; post-quantum split-key `age::pq` (ML-KEM-768 + X25519) OpenDAL CAS vault; round-trip verification and `scrub`; SQLite WAL + FTS5 search; `ratatui` TUI; read-only `rmcp` stdio MCP; and read-only `gc --dry-run`.
- **Datasets, failure analysis, and self-hosted daemon (`tv-export`, `tv-improve`, `tv-daemon`)** — Rights-filtered dataset exports (Parquet, ATIF, SFT, DPO, RLVR, SWE-bench); failure clustering, Fix Ladder Markdown proposals, and SHA-256 holdout evaluation; headless `tracevaultd` HTTP CAS receiver, secondary ciphertext replication, and Streamable HTTP MCP; plus `export`, `improve`, and `replicate` CLI subcommands.
- **Operations, CI, and documentation** — [Architecture](docs/architecture.md), [Privacy and data rights](docs/privacy-and-data-rights.md), [Self-hosting](docs/self-hosting.md), [Security](SECURITY.md), and [Contributing](CONTRIBUTING.md) guides; [CI](.github/workflows/ci.yml) and [release](.github/workflows/release.yml) workflows; and hardened [Dockerfile](deploy/Dockerfile), [Docker Compose](deploy/docker-compose.yml), and [systemd unit](deploy/tracevaultd.service).

### Changed

- Replaced the TypeScript/Bun prototype with a pure Rust 2024 workspace using an OpenDAL content-addressed vault and independent raw/sanitized `age::pq` identities. Default CLI vault home is `~/.local/share/tracevault`.

### Security

- Enforced separate Cargo release builds for `tv-cli` and `tv-daemon` plus `nm`/`strings` symbol verification so `raw-custody` is never linked into `tracevaultd` ([Release isolation](SECURITY.md#release-isolation)).
- Enabled keyless receiver mode so `tracevaultd` can ingest and store encrypted CAS objects without either private identity.
- Assembled synthetic token patterns in test suites via compile-time `concat!` to prevent static secret-scanner false positives while keeping full redaction test coverage.

## [0.1.0-ts-prototype] - 2026-12-19

### Added

- Archived `v0.1.0-ts-prototype` tag preserving the initial TypeScript/Bun prototype with linked T3 + Codex collection, restic-backed storage, FTS5 search, an OpenTUI browser, and read-only stdio MCP.
