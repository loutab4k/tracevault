# TraceVault

**Local-first, post-quantum encrypted archive, search engine, and dataset pipeline for AI coding-agent sessions.**

[![CI](https://github.com/loutab4k/tracevault/actions/workflows/ci.yml/badge.svg)](https://github.com/loutab4k/tracevault/actions/workflows/ci.yml)
[![Rust 1.95+ (Edition 2024)](https://img.shields.io/badge/rust-1.95%2B%20(2024)-orange.svg)](Cargo.toml)
[![unsafe_code = forbid](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Coding-agent sessions pile up across incompatible local SQLite databases and JSONL logs — hard to search, risky to feed back to other agents, and painful to clean up without losing context. TraceVault collects them read-only into an immutable, redacted, content-addressed archive you control: searchable in milliseconds with SQLite FTS5, browsable in a `ratatui` terminal UI or read-only MCP gateway, exportable to training and evaluation datasets under explicit data-rights rules, and ready to sync to your own Linux server or NAS when you outgrow a single machine.

---

## Why TraceVault

- **Cryptographic split-key isolation** — Raw source artifacts and redacted views are encrypted with two separate post-quantum `age::pq` identities (**ML-KEM-768 + X25519**) over OpenDAL. Even if an agent, MCP client, or self-hosted `tracevaultd` instance is compromised, it physically lacks the key to decrypt `raw/` data.
- **Redaction and data rights by construction** — A linear-time redaction gate masks API tokens, private keys, URL credentials, and high-entropy secrets before blob offloading or indexing. `client_nda` and `secret` classifications ratchet monotonically across every revision and stay physically excluded from FTS5, MCP, dataset exports, and failure analytics.
- **One archive across coding agents** — Built-in read-only adapters for **T3**, **Codex**, **Claude Code**, and **OpenCode**, plus a language-agnostic [plugin protocol](docs/plugin-protocol.md) for custom clients.
- **From past failures to datasets and fixes** — Export verified, rights-cleared cases to **Parquet**, **ATIF**, **SFT**, **DPO**, **RLVR**, or **SWE-bench**, or use the **Fix Ladder** engine to cluster recurring failure tags, draft human-reviewed proposals, and evaluate holdout coverage.
- **Single laptop today, own hardware tomorrow** — Runs completely offline on local storage with zero server required. When you want off-machine storage or shared read-only MCP, deploy the optional headless `tracevaultd` daemon (systemd or Docker Compose) without ever placing `raw.agekey` on the server.

## How it works

```mermaid
flowchart LR
    Clients["Coding Agents (T3, Codex, Claude, OpenCode, Plugins)"]
    Ingest["Read-Only Adapters & Redaction Gate"]
    Raw["Raw Artifacts (raw.agekey)"]
    San["Sanitized Trace & Card (sanitized.agekey)"]
    CAS["Split-Key CAS Vault (OpenDAL, zstd + age::pq)"]
    Index["SQLite FTS5 & Ratatui TUI"]
    MCP["Read-Only MCP Gateway (stdio / HTTP)"]
    Export["Rights-Gated Datasets (Parquet, ATIF, JSONL)"]
    Improve["Fix Ladder (Clusters, Drafts, Holdout Eval)"]
    Replica["Secondary Vault / tracevaultd (Opaque Ciphertext)"]

    Clients --> Ingest
    Ingest --> Raw
    Ingest --> San
    Raw --> CAS
    San --> CAS
    CAS --> Replica
    San --> Index
    CAS -->|"sanitized only"| MCP
    CAS -->|"sanitized only"| Export
    Index --> Improve
```

## Supported sources and dataset exports

| Source | CLI flag | How TraceVault reads it |
| :--- | :--- | :--- |
| **T3** | `--t3-thread <ID>` | Read-only SQLite snapshot; links native Codex sessions (optional `--heuristic-link`) |
| **Codex** | `--codex-thread <ID>` | Read-only `state_5.sqlite` snapshot + JSONL / `.jsonl.zst` rollouts |
| **Claude Code** | `--claude-session <ID>` | Read-only JSONL session files |
| **OpenCode** | `--opencode-session <ID>` | Read-only SQLite snapshot (`session`, `message`, `part`) |
| **External plugin** | `--plugin-bin`, `--plugin-name`, `--plugin-session` | Executable implementing `discover` and `load <native_id>` ([spec](docs/plugin-protocol.md)) |

| Export format | Output | Intended use |
| :--- | :--- | :--- |
| `parquet` | Apache Parquet (Arrow 60, ZSTD) | Analytics, DuckDB / Polars queries, bulk dataset pipelines |
| `atif` | ATIF-v1.6 JSON array (`.json`) | Trajectory benchmarks with per-step `reasoning` (`steps[].reasoning`) |
| `sft` / `dpo` / `rlvr` / `swe-bench` | JSON Lines (`.jsonl`) | Supervised fine-tuning, preference tuning, RLVR, and SWE-bench workflows |

## Build from source

Requires **Rust 1.95 or newer** (Edition 2024) on Unix. Run from the repository root:

> [!IMPORTANT]
> **Build `tv-cli` and `tv-daemon` in separate Cargo invocations.** Only `tv-cli` enables `tv-vault/raw-custody`. Running a single workspace release build or passing both `-p tv-cli -p tv-daemon` triggers Cargo feature unification and can link raw-key code into `tracevaultd`. See [Release isolation](SECURITY.md#release-isolation) before distributing binaries.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
export PATH="$PWD/target/release:$PATH"
```

## 60-second quickstart (synthetic data)

Run this from the repository root using the [bundled synthetic T3 + Codex fixture](fixtures/t3-codex-basic/README.md). A temporary `TRACEVAULT_HOME` keeps the walkthrough completely isolated from any real archive.

### 1. Initialize, collect, encrypt, and verify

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

That links two source artifacts into one immutable revision with 7 redacted events and 1 offloaded blob, writes 5 encrypted CAS objects locally, reads every object back to verify integrity, and confirms vault health. No server is required.

For real sessions, pass `--t3-thread`, `--codex-thread`, `--claude-session`, `--opencode-session`, or the three plugin flags (`tracevault collect --help` lists path overrides) and set `--data-rights` accurately — `own-open` above is only for the synthetic fixture.

### 2. Search and inspect

```sh
tracevault search TLS --error-tag tuf_provenance_error
tracevault read "$case_id" --view card
tracevault read "$case_id" --view events --offset 0 --limit 5
tracevault tui
```

In the TUI: `/` searches, `Enter` returns to navigation, `Tab` switches views, and `q` quits.

### 3. Export datasets and analyze failures

With no `<vault_home>/policy.toml`, export requires both `--allow-export` and an explicit `--allow-rights` filter. The one-case fixture lowers `--min-cases` from its default of `2` to `1`:

```sh
tracevault export --format parquet --output "$demo/cases.parquet" \
  --case-id "$case_id" --allow-rights own-open --allow-export

tracevault improve cluster --min-cases 1
tracevault improve propose --min-cases 1 --output-dir "$demo/drafts"
tracevault improve eval --min-cases 1 --holdout-ratio 20
```

Improvement proposals are Markdown drafts written for human review — TraceVault never edits target repositories or auto-applies changes.

### 4. Replicate ciphertext and inspect retention

```sh
tracevault replicate "$case_id" --secondary-dir "$demo/secondary"
tracevault gc --dry-run --json
```

`replicate` copies opaque ciphertext across both domains and verifies BLAKE3 hashes on read-back — for a real backup, target independent storage and keep recovery copies of your keys and `index.sqlite` separately. `gc` is strictly read-only (`--dry-run`) and reports retention blockers without deleting source data.

### 5. Connect an MCP client or run a headless receiver

Point any local MCP client at stdio using the same `TRACEVAULT_HOME` to expose read-only `search_cases` and `read_case` tools:

```sh
tracevault mcp
```

Or launch a standalone, keyless HTTP ciphertext receiver on `127.0.0.1:8787` (check `GET /healthz` from another terminal, stop with `Ctrl-C`):

```sh
TRACEVAULTD_TOKEN="$(openssl rand -hex 32)" tracevaultd --vault-home "${demo:?}/receiver"
```

An empty receiver runs without keys or an index, so `/mcp` stays disabled (`503`) until you explicitly provision `sanitized.agekey` and a read-only SQLite snapshot. Never point `tracevaultd` at a workstation home, `raw.agekey`, or staging directory — see the [self-hosting guide](docs/self-hosting.md).

## CLI at a glance

| Command | Purpose |
| :--- | :--- |
| `init`, `status`, `list`, `doctor` | Initialize keys and vault metadata, inspect status, list cases, verify permissions and adapters |
| `collect` | Load, link, redact, distill, stage, and index a session revision |
| `upload-and-verify`, `scrub` | Encrypt and upload staged files to the CAS, then restore and verify every digest |
| `search`, `read`, `tui` | Query SQLite FTS5, read sanitized views (`card`, `outline`, `events`, `blob`), or browse interactively |
| `export` | Write rights-filtered Parquet, ATIF, SFT, DPO, RLVR, or SWE-bench datasets |
| `improve` | Run `cluster`, `propose`, or `eval` over searchable failure cards |
| `replicate`, `gc` | Replicate verified ciphertext to secondary storage; inspect retention candidates (`--dry-run` only) |
| `mcp` | Serve read-only sanitized `search_cases` and `read_case` over `rmcp` stdio |

## Security and privacy boundaries

> [!WARNING]
> **Local staging, index, cache, and exports are plaintext on disk.** Protect `<vault_home>` (default `~/.local/share/tracevault`) with OS user isolation and full-disk encryption. `staging/` retains unredacted source data after upload, `exclude_paths` in policy files is parsed but does not yet filter source files, and repository-level `allow_export` is not a lasting export veto. Review [Privacy and data rights](docs/privacy-and-data-rights.md) and [Security](SECURITY.md) before archiving real sessions.

## Workspace layout

TraceVault is a 10-crate pure Rust 2024 workspace with `unsafe_code = "forbid"` and zero lint suppressions:

| Crate | Responsibility |
| :--- | :--- |
| [`tv-spec`](crates/tv-spec/src/lib.rs) | Open Trajectory Format types, monotonic classification, typestate lifecycle, and JSON schemas |
| [`tv-redact`](crates/tv-redact/src/lib.rs) | Linear-time redaction gate (Aho-Corasick prefilter, built-in/custom rules, entropy filter) |
| [`tv-adapters`](crates/tv-adapters/src/lib.rs) | Read-only T3, Codex, Claude Code, OpenCode, and plugin loaders, linking, blob offload, atomic staging |
| [`tv-vault`](crates/tv-vault/src/lib.rs) | Split-key `age::pq` crypto, OpenDAL CAS storage, round-trip verification, `raw-custody` feature gate |
| [`tv-index`](crates/tv-index/src/lib.rs) | SQLite WAL + FTS5 index, monotonic ratcheting, and digest-verified read cache |
| [`tv-gateway`](crates/tv-gateway/src/lib.rs) | Rights-enforced sanitized reader, `<untrusted_case_data>` prompt-injection framing, `rmcp` tools |
| [`tv-export`](crates/tv-export/src/lib.rs) | Rights-filtered Parquet, ATIF, and SFT/DPO/RLVR/SWE-bench dataset writers |
| [`tv-improve`](crates/tv-improve/src/lib.rs) | Deterministic failure clustering, Fix Ladder Markdown proposals, and SHA-256 holdout evaluation |
| [`tv-cli`](crates/tv-cli/src/commands.rs) | `tracevault` workstation binary, `ratatui` TUI, and stdio MCP |
| [`tv-daemon`](crates/tv-daemon/src/main.rs) | `tracevaultd` headless CAS receiver, secondary replicator, and Streamable HTTP MCP |

## Documentation

| Guide | What it covers |
| :--- | :--- |
| [Architecture](docs/architecture.md) | Process trust boundaries, end-to-end data flow, on-disk & CAS layouts, HTTP API |
| [Privacy and data rights](docs/privacy-and-data-rights.md) | `.archive-policy.toml`, monotonic ratcheting, `vault_only`, redaction gate, export authorization |
| [Self-hosting](docs/self-hosting.md) | Deploying `tracevaultd` with systemd or Docker Compose, ZFS, Nginx TLS, replication, HTTP MCP |
| [Plugin protocol](docs/plugin-protocol.md) | Writing a `tracevault-adapter-<name>` executable for custom coding agents |
| [Security](SECURITY.md) | Vulnerability reporting, split-key custody, release isolation verification, HTTP auth |
| [Contributing](CONTRIBUTING.md) | Human-only contributor policy, Rust conventions, local CI and isolation checks |
| [RFC-0001](spec/RFC-0001-open-trajectory-format.md) & [RFC-0002](spec/RFC-0002-split-key-cas-vault.md) | Open Trajectory Format (OTF) and split-key CAS specifications |
| [Changelog](CHANGELOG.md) | Release and milestone history |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
