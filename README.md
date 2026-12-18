# TraceVault

Local-first engineering session archive, split-key Content-Addressed Vault (`BLAKE3` + `zstd` + `age` over `OpenDAL`), FTS5 search, `ratatui` TUI, read-only MCP (`rmcp`), and Open Trajectory Format (`OTF`) engine in pure Rust.

Licensed under the [Apache License, Version 2.0](LICENSE).

## Specifications
- [RFC-0001: Open Trajectory Format (OTF)](spec/RFC-0001-open-trajectory-format.md)
- [RFC-0002: Split-Key CAS Vault & Two-Binary Topology](spec/RFC-0002-split-key-cas-vault.md)
- Generated JSON Schemas: `spec/schemas/*.schema.json` (checked via `cargo run -p tv-spec --bin emit-schemas -- --check`)

## Workspace Crates
- `tv-spec`: Zero-I/O OTF types, `.archive-policy.toml`, typestate lifecycle, JSON Schema emitter
- `tv-redact`: Linear-time `O(n)` Redaction Gate
- `tv-adapters`: Read-only client adapters (`T3`, `Codex`, `Claude Code`, `OpenCode`, `Cursor`, `agy`) + external plugin protocol
- `tv-vault`: Split-key CAS (`BLAKE3` + `zstd` + `age`) over `OpenDAL`
- `tv-index`: Bundled SQLite FTS5 index, immutable revisions, `0700`/`0600` LRU cache
- `tv-gateway`: Read-only Agent Read Gateway + `rmcp` server (`SanitizedKeyRing` only)
- `tv-export`: Data-rights-enforced Parquet/Arrow & trajectory dataset exporter
- `tv-improve`: Failure clustering, Fix Ladder proposals, and holdout evaluation
- `tv-cli` (`tracevault`) & `tv-daemon` (`tracevaultd`)
