# TraceVault

**Local-first, post-quantum encrypted archive, search engine, and dataset pipeline for AI coding-agent sessions.**

[![CI](https://github.com/loutab4k/tracevault/actions/workflows/ci.yml/badge.svg)](https://github.com/loutab4k/tracevault/actions/workflows/ci.yml)
[![Rust 1.95+ (Edition 2024)](https://img.shields.io/badge/rust-1.95%2B%20(2024)-orange.svg)](Cargo.toml)
[![unsafe_code = forbid](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Coding-agent sessions pile up across incompatible local SQLite databases and JSONL logs — hard to search, risky to feed back to other agents, and painful to clean up without losing context. TraceVault collects them read-only into an immutable, redacted, content-addressed archive you control: searchable in milliseconds with SQLite FTS5, browsable in a `ratatui` terminal UI or read-only MCP gateway, exportable to training and evaluation datasets under explicit data-rights rules, and ready to sync to your own Linux server, NAS, or cloud object store when you outgrow a single machine.

---

## Why TraceVault

- **Cryptographic split-key isolation** — Raw source artifacts and redacted views are encrypted with two separate post-quantum `age::pq` identities (**ML-KEM-768 + X25519**) over a hardened filesystem CAS, remote HTTP `tracevaultd`, or OpenDAL cloud backends. Even if an agent, MCP client, or self-hosted `tracevaultd` instance is compromised, it physically lacks the key to decrypt `raw/` data.
- **Redaction and data rights by construction** — A linear-time redaction gate masks API tokens, private keys, URL credentials, and high-entropy secrets before blob offloading or indexing. `exclude_paths` globs block excluded workspaces and redact matching tool events, repository `allow_export = false` persists as a monotonic export veto, and `client_nda` / `secret` classifications ratchet monotonically across every revision while staying excluded from FTS5, MCP, dataset exports, and failure analytics.
- **One archive across coding agents** — Built-in read-only adapters for **T3**, **Codex**, **Claude Code**, **OpenCode**, **Gemini CLI**, and **Zed**, plus a language-agnostic [plugin protocol](docs/plugin-protocol.md) with a runnable [sample adapter](examples/plugins/tracevault-adapter-sample).
- **From past failures to datasets and fixes** — Export verified, rights-cleared cases to **Parquet**, **ATIF-v1.6**, **SFT**, **DPO**, **RLVR**, or **SWE-bench**, or use the **Fix Ladder** engine to cluster recurring failure tags, draft human-reviewed proposals, and evaluate holdout coverage.
- **Single laptop today, own hardware tomorrow** — Runs completely offline on local storage with zero server required. When you want off-machine storage or shared read-only MCP, point `--vault-url` or `<vault_home>/config.toml` at an optional headless `tracevaultd` daemon (systemd, Docker Compose, or GHCR image) with scoped write/MCP tokens — without ever placing `raw.agekey` on the server.

## How it works

```mermaid
flowchart LR
    Clients["Coding Agent Sessions and Plugins"]
    Ingest["Read-Only Adapters, Path Exclusions & Redaction Gate"]
    Raw["Raw Artifacts (raw.agekey)"]
    San["Sanitized Trace & Card (sanitized.agekey)"]
    CAS["Split-Key CAS Vault (LocalFs / HTTP / OpenDAL, zstd + age::pq)"]
    Index["SQLite FTS5 & Ratatui TUI"]
    MCP["Read-Only MCP Gateway (stdio / HTTP)"]
    Export["Rights-Gated Datasets (Parquet, ATIF-v1.6, JSONL)"]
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

## How TraceVault compares to Zed Delta / DeltaDB

TraceVault and Zed Delta / DeltaDB solve different problems and fit together as complementary layers rather than competitors:

| Layer | Focus | Primary job |
| :--- | :--- | :--- |
| **Zed Delta / DeltaDB** | Collaborative team workflow | Live code review, sharing work between commits, and replacing pull requests while code is being written. |
| **TraceVault** | Local-first archive & AI-lab data plane | Post-quantum split-key (`age::pq`) cryptographic isolation, strict `client_nda` / `vault_only` governance, safe disk retention, rights-gated dataset exports (`Parquet`, `ATIF-v1.6`, `SFT`, `DPO`, `RLVR`, `SWE-bench`), and Fix Ladder rule improvement. |

Use DeltaDB to collaborate live on in-progress work, and TraceVault to preserve, search, govern, and learn from finished sessions across every coding agent you use. A future DeltaDB import adapter fits naturally alongside TraceVault's existing read-only sources.

## Supported sources and dataset exports

| Source | CLI flag | How TraceVault reads it |
| :--- | :--- | :--- |
| **T3** | `--t3-thread <ID>` | Read-only SQLite snapshot; links native Codex sessions (optional `--heuristic-link`) |
| **Codex** | `--codex-thread <ID>` | Read-only `state_*.sqlite` snapshot (probing latest, falling back to `state_5.sqlite`) + JSONL / `.jsonl.zst` rollouts |
| **Claude Code** | `--claude-session <ID>` | Read-only JSONL session files |
| **OpenCode** | `--opencode-session <ID>` | Read-only SQLite snapshot (`session`, `message`, `part`) |
| **Gemini CLI** | `--gemini-session <ID>` | JSONL and legacy JSON recordings under `~/.gemini/tmp/<project>/chats/` (override the root with `--gemini-dir`) |
| **Zed** | `--zed-thread <ID>` | Read-only SQLite snapshot of agent threads, stored as JSON or zstd-compressed JSON (override the database with `--zed-db`) |
| **External plugin** | `--plugin-bin`, `--plugin-name`, `--plugin-session` | Executable implementing `discover` and `load <native_id>` ([spec](docs/plugin-protocol.md), [sample](examples/plugins/tracevault-adapter-sample)) |

TraceVault looks for Zed threads in `~/Library/Application Support/Zed/threads/threads.db` on macOS, `%LOCALAPPDATA%\Zed\threads\threads.db` on Windows (falling back to `%USERPROFILE%\AppData\Local\Zed\threads\threads.db`), and `$XDG_DATA_HOME/zed/threads/threads.db` on Linux (falling back to `~/.local/share/zed/threads/threads.db`). By default, `tracevault doctor` only checks whether the Zed database exists. Pass `--zed-db <PATH>` to check thread discovery.

To find a session, run the discovery command for its source.

```sh
tracevault discover --source gemini-cli
tracevault discover --source zed
```

Use a native ID from the output with `tracevault collect --gemini-session <ID>` or `tracevault collect --zed-thread <ID>`.

| Export format | Output | Intended use |
| :--- | :--- | :--- |
| `parquet` | Apache Parquet (Arrow 60, ZSTD) | Analytics, DuckDB / Polars queries, bulk dataset pipelines |
| `atif` | ATIF-v1.6 JSON array (`.json`) | Trajectory benchmarks with per-step `reasoning` (`steps[].reasoning`); ATIF v2.0 is tracked in [Roadmap](docs/roadmap.md) |
| `sft` / `dpo` / `rlvr` / `swe-bench` | JSON Lines (`.jsonl`) | Supervised fine-tuning, preference tuning, RLVR, and SWE-bench workflows |

## Install or build from source

### Install scripts (`install.sh` / `install.ps1`), Homebrew, `mise`, and `cargo-binstall`

Tagged releases publish prebuilt binaries for **Linux** (`x86_64-gnu`, `aarch64-gnu`, `x86_64-musl`), **macOS Apple Silicon** (`aarch64-apple-darwin`), and **Windows** (`x86_64-pc-windows-msvc` `.zip`), alongside `SHA256SUMS.txt`, a generated Homebrew formula (`tracevault.rb`), signed build-provenance attestations (`actions/attest-build-provenance`), and container images (`ghcr.io/loutab4k/tracevaultd`).

| Channel | Command | Verification |
| :--- | :--- | :--- |
| **macOS (Apple Silicon) & Linux (`install.sh`)** | `curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/loutab4k/tracevault/main/install.sh \| sh` | Verifies `SHA256SUMS.txt`, tar entries, and exact `--version` (set `TRACEVAULT_VERIFY_ATTESTATION=1` with `gh` for provenance verification; `TRACEVAULT_VERSION=vX.Y.Z` pins a release) |
| **Windows PowerShell (`install.ps1`)** | `irm https://raw.githubusercontent.com/loutab4k/tracevault/main/install.ps1 \| iex` | Verifies TLS 1.2+ redirects, `SHA256SUMS.txt`, root-only zip members, and exact `--version` (set `$env:TRACEVAULT_VERIFY_ATTESTATION='1'` with `gh`; `$env:TRACEVAULT_VERSION='vX.Y.Z'` pins a release) |
| **`mise`** | `mise use -g github:loutab4k/tracevault` | Pin a release tag and `checksum = "sha256:..."` in `mise` config |
| **Homebrew** | Download `tracevault.rb` from a release and run `brew install --formula ./tracevault.rb` | Formula embeds platform SHA-256 digests (`ruby -c` checked in CI) |
| **`cargo-binstall`** | `cargo binstall tv-cli` (or `tv-daemon`) once published to crates.io | Uses `[package.metadata.binstall]` in [`crates/tv-cli/Cargo.toml`](crates/tv-cli/Cargo.toml) and [`crates/tv-daemon/Cargo.toml`](crates/tv-daemon/Cargo.toml) |
| **Docker / GHCR (`tracevaultd`)** | `docker pull ghcr.io/loutab4k/tracevaultd:<tag>` | Signed with `actions/attest-build-provenance` (no `raw-custody`) |

Before installing a downloaded release archive manually, verify both its GitHub build-provenance attestation and SHA-256 checksum (see [Release attestation verification](SECURITY.md#release-attestation-verification) for full steps, including container images):

```sh
gh attestation verify tracevault-<tag>-<target>.tar.gz --repo loutab4k/tracevault
sha256sum --check --ignore-missing SHA256SUMS.txt
```

### Build from source

Requires **Rust 1.95 or newer** (Edition 2024) on Linux, macOS (Apple Silicon), or Windows. Run from the repository root:

> [!IMPORTANT]
> **Build `tv-cli` and `tv-daemon` in separate Cargo invocations.** Only `tv-cli` enables `tv-vault/raw-custody`. Running a single workspace release build or passing both `-p tv-cli -p tv-daemon` triggers Cargo feature unification and can link raw-key code into `tracevaultd`. See [Release isolation](SECURITY.md#release-isolation) before distributing binaries.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
export PATH="$PWD/target/release:$PATH"
```

## 60-second quickstart (synthetic data)

Run this from the repository root using the [bundled synthetic T3 + Codex fixture](fixtures/t3-codex-basic/README.md). A temporary `TRACEVAULT_HOME` keeps the walkthrough completely isolated from any real archive.

### 1. Discover, initialize, collect, encrypt, and verify

```sh
demo=$(mktemp -d "${TMPDIR:-/tmp}/tracevault.XXXXXXXX")
export TRACEVAULT_HOME="${demo:?}/home"

tracevault discover --source t3 \
  --t3-db fixtures/t3-codex-basic/inputs/t3/statev2.sqlite

tracevault init
tracevault collect --t3-thread t3:fixture-0001 \
  --t3-db fixtures/t3-codex-basic/inputs/t3/statev2.sqlite \
  --codex-dir fixtures/t3-codex-basic/inputs/codex \
  --data-rights own-open

case_id=2026-12-03_t3_c7407531
tracevault upload-and-verify "$case_id" --purge-staging
tracevault scrub "$case_id"
tracevault doctor
```

That links two source artifacts into one immutable revision with 7 redacted events and 1 offloaded blob, writes 5 encrypted CAS objects locally, reads every object back to verify integrity, clears the verified staging copy (`--purge-staging`, or run `tracevault purge-staging` later), and confirms vault health. No server is required.

For daily workstation updates across all detected local agents and `PATH` plugins, use `tracevault sync --since 7d --upload --purge-staging`. Add a source filter such as `--source gemini-cli` or `--source zed` to update one client. For a single session, choose the [source flags](#supported-sources-and-dataset-exports) and set `--data-rights` accurately. The `own-open` setting above is only for the synthetic fixture.

### 2. Search and inspect

```sh
tracevault search TLS --error-tag tuf_provenance_error
tracevault read "$case_id" --view card
tracevault read "$case_id" --view events --offset 0 --limit 5
tracevault tui
```

In the TUI: `/` searches, `Enter` returns to navigation, `Tab` switches views, and `q` quits. Generate shell completions anytime with `tracevault completions zsh` (or `bash`, `fish`, `elvish`, `powershell`).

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
tracevault gc --json
```

`replicate` copies opaque ciphertext across both domains and verifies BLAKE3 hashes on read-back — for a real backup, target independent storage and keep recovery copies of your keys and `index.sqlite` separately. `gc` defaults to read-only dry-run mode and reports retention blockers without deleting source data (`--execute` remains locked and exits with status `2`).

### 5. Connect an MCP client or run a headless receiver

Point any local MCP client at stdio using the same `TRACEVAULT_HOME` to expose read-only `search_cases` and `read_case` tools:

```sh
tracevault mcp
```

Or launch a standalone, keyless HTTP ciphertext receiver on `127.0.0.1:8787` with scoped tokens (probe it from another terminal with `tracevaultd healthcheck`, stop with `Ctrl-C`):

```sh
TRACEVAULT_WRITE_TOKEN="$(openssl rand -hex 32)" \
TRACEVAULT_MCP_TOKEN="$(openssl rand -hex 32)" \
tracevaultd --vault-home "${demo:?}/receiver" \
  --write-token-env TRACEVAULT_WRITE_TOKEN \
  --mcp-read-token-env TRACEVAULT_MCP_TOKEN
```

Workstations can target a remote `tracevaultd` directly with `--vault-url https://... --vault-token-env ...` (or `--vault-token-file`), or persist `local`, `http`, `s3`, `webdav`, or `gdrive` backend settings (never inline secrets) in `<vault_home>/config.toml`. An empty receiver runs without keys or an index, so `/mcp` stays disabled (`503`) until you explicitly provision `sanitized.agekey` and a read-only SQLite snapshot. Never point `tracevaultd` at a workstation home, `raw.agekey`, or staging directory — see the [self-hosting guide](docs/self-hosting.md).

## CLI at a glance

| Command | Purpose |
| :--- | :--- |
| `init`, `status`, `list`, `doctor` | Initialize keys and vault metadata, inspect status, list cases (masking `vault_only` by default), verify permissions and adapters |
| `discover`, `sync` | List local sessions and `PATH` plugins without collecting; incrementally collect (`--since`), upload, replicate, and optionally purge verified staging |
| `collect` | Load, link, enforce path exclusions, redact, distill, stage, and index one session revision |
| `upload-and-verify`, `scrub`, `purge-staging` | Encrypt and upload staged files to local/HTTP/cloud CAS, verify full restore (`--purge-staging` optional), scrub both key domains, or clear verified staging copies |
| `search`, `read`, `tui` | Query SQLite FTS5, read framed sanitized views (`card`, `outline`, `events`, `blob`), or browse interactively |
| `export` | Write rights-filtered Parquet, ATIF-v1.6, SFT, DPO, RLVR, or SWE-bench datasets |
| `improve` | Run `cluster`, `propose`, or `eval` over searchable failure cards |
| `replicate`, `gc` | Replicate verified ciphertext to secondary storage; preview retention blockers (`gc` defaults to dry-run; `--execute` locked exit `2`) |
| `mcp`, `skills`, `completions` | Serve read-only sanitized `search_cases` and `read_case` over `rmcp` stdio; print the version-matched `SKILL.md` (`skills get`); emit shell completion scripts |

Global options include `--vault-home`, `--vault-dir`, `--vault-url` (with `--vault-token-env` / `--vault-token-file`), and `--json`. The daemon binary also provides `tracevaultd healthcheck` for unauthenticated `/healthz` probes.

## Security and privacy boundaries

> [!WARNING]
> **Local unpurged staging, index, cache, and exports are plaintext on disk.** Protect `<vault_home>` (default `~/.local/share/tracevault`) with OS user isolation and full-disk encryption. `exclude_paths` globs and repository `allow_export = false` vetoes are enforced at collection and export time, and `--purge-staging` / `tracevault purge-staging` remove verified staging copies immediately after `RestoreProof` — but unpurged staging directories, `index.sqlite`, `cache/`, dataset exports, and proposal drafts still sit unencrypted on disk. Review [Privacy and data rights](docs/privacy-and-data-rights.md) and [Security](SECURITY.md) before archiving real sessions.

## Workspace layout

TraceVault is a 10-crate pure Rust 2024 workspace with `unsafe_code = "forbid"`, zero lint suppressions, and every source file under `crates/*/src/` kept at `<= 1000` lines:

| Crate | Responsibility |
| :--- | :--- |
| [`tv-spec`](crates/tv-spec/src/lib.rs) | Open Trajectory Format types, monotonic classification, typestate lifecycle, Kani proofs, and JSON schemas |
| [`tv-redact`](crates/tv-redact/src/lib.rs) | Linear-time redaction gate (Aho-Corasick prefilter, built-in/custom rules, entropy filter) |
| [`tv-adapters`](crates/tv-adapters/src/lib.rs) | Six read-only native adapters, plugin loader, `exclude_paths` enforcement, linking, blob offload, atomic staging |
| [`tv-vault`](crates/tv-vault/src/lib.rs) | Split-key `age::pq` crypto, hardened `LocalFsVault`, remote HTTP and OpenDAL CAS backends, round-trip verification, `raw-custody` feature gate |
| [`tv-index`](crates/tv-index/src/lib.rs) | SQLite WAL + FTS5 index, monotonic ratcheting, `vault_only` metadata blanking, and digest-verified read cache |
| [`tv-gateway`](crates/tv-gateway/src/lib.rs) | Rights-enforced sanitized reader, `<untrusted_case_data>` prompt-injection framing, `rmcp` tools |
| [`tv-export`](crates/tv-export/src/lib.rs) | Rights-filtered Parquet, ATIF-v1.6, and SFT/DPO/RLVR/SWE-bench dataset writers |
| [`tv-improve`](crates/tv-improve/src/lib.rs) | Deterministic failure clustering, Fix Ladder Markdown proposals, and SHA-256 holdout evaluation |
| [`tv-cli`](crates/tv-cli/src/commands/mod.rs) | `tracevault` workstation binary, `discover`/`sync`/`purge-staging`/`completions`, `ratatui` TUI, and stdio MCP |
| [`tv-daemon`](crates/tv-daemon/src/main.rs) | `tracevaultd` headless CAS receiver, scoped auth, secondary replicator, Streamable HTTP MCP, and `healthcheck` |

## Documentation

| Guide | What it covers |
| :--- | :--- |
| [Architecture](docs/architecture.md) | Process trust boundaries, end-to-end data flow, on-disk & CAS layouts, HTTP API |
| [Privacy and data rights](docs/privacy-and-data-rights.md) | `.archive-policy.toml`, monotonic ratcheting, `vault_only`, redaction gate, export authorization |
| [Self-hosting](docs/self-hosting.md) | Deploying `tracevaultd` with systemd or Docker Compose, ZFS, Nginx TLS, replication, HTTP MCP |
| [Plugin protocol](docs/plugin-protocol.md) | Writing a `tracevault-adapter-<name>` executable (plus [sample plugin](examples/plugins/tracevault-adapter-sample)) |
| [Agent skill](skills/tracevault/SKILL.md) | Version-matched `SKILL.md` guide (`tracevault skills get`) for safe `search_cases` → `read_case` usage |
| [Roadmap](docs/roadmap.md) | Shipped adapters and plans for ACP interoperability, ATIF v2.0, an offline model catalog, and sandboxed plugins |
| [Demo tape](docs/demo.tape) | Reproducible VHS terminal recording script (`discover` → `collect` → `upload-and-verify` → `search` → `tui` → `export`) |
| [Security](SECURITY.md) | Vulnerability reporting, split-key custody, release isolation & attestations, local hardening, scoped HTTP auth |
| [Contributing](CONTRIBUTING.md) | Human-only contributor policy, Rust conventions, local CI, `cargo-deny`, Kani, mutation, and snapshot checks |
| [RFC-0001](spec/RFC-0001-open-trajectory-format.md) & [RFC-0002](spec/RFC-0002-split-key-cas-vault.md) | Open Trajectory Format (OTF) and split-key CAS specifications |
| [Changelog](CHANGELOG.md) | Release and milestone history |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
