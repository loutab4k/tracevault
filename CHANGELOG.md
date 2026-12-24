# Changelog

All notable changes to TraceVault are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.3] - 2026-12-25

### Fixed

- **Windows release PE/PDB isolation lookup:** Locate `llvm-pdbutil.exe` from `PATH`, preinstalled `C:\Program Files\LLVM\bin`, or Visual Studio LLVM tools (instead of Rust's `llvm-tools` sysroot, which does not bundle `llvm-pdbutil`), and verify `llvm-pdbutil` availability inside `checks (windows-latest)`.

## [0.2.2] - 2026-12-25

### Added

- **First-class Windows (`x86_64-pc-windows-msvc`) support:** Added cross-platform Windows local-disk path validation (`C:/...` policy paths, verbatim `\\?\` stripping, fail-closed UNC/SMB/DeviceNS/NTFS-ADS guards across policies, `.git`, `exclude_paths`, and `checked_directory`), Windows SQLite immutable URI encoding and header-stamped snapshot checks, `USERPROFILE`/`LOCALAPPDATA` defaults, `.exe`/`.cmd`/`.bat` plugin discovery with strict `native_id` allowlist and `taskkill` cleanup, Windows `.vault.lock` locking, `windows-latest` CI and `.zip` release builds with `llvm-pdbutil` PE/PDB isolation verification, and a SHA-256-verified [`install.ps1`](install.ps1) installer.
- **Repository line-ending normalization:** Added `.gitattributes` enforcing LF endings for text files and binary handling for `.sqlite`/`.zst` fixtures across Windows and Unix checkouts.
- **Local Mac gate & nightly deep assurance:** Added [`scripts/check`](scripts/check) (`sccache`, `nextest`, `osv-scanner`, `zizmor`, `actionlint`, `duckdb` Parquet verification, plus `--deep` mode) with [`.githooks/pre-push`](.githooks/pre-push) / [`scripts/setup-hooks`](scripts/setup-hooks), [`osv-scanner.toml`](osv-scanner.toml), [`.dive-ci`](.dive-ci), and [`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) (`macos-26` → `macos-15`, `cargo-mutants`, `cargo-llvm-cov`).

### Changed

- **Optimized CI & release pipeline:** Upgraded CI and release toolchains to Rust `1.101.0` with `CARGO_PROFILE_RELEASE_TRIM_PATHS=object` on release builds (preserving MSRV `1.95.0`), enabled the `mold` linker on Linux jobs, added digest-pinned `rhysd/actionlint` and `wagoodman/dive --ci` container checks, raised Dependabot cooldowns to 7 days, switched macOS Apple Silicon runners to `macos-26` with automatic `macos-15` fallback on unassigned runner timeouts (`MACOSX_DEPLOYMENT_TARGET=11.0` on releases), and kept PR `ci-gate` strictly on deterministic Linux/Windows runners while running macOS CI on `main`, `nightly`, `Release`, and `run-macos`-labeled PRs.

## [0.2.1] - 2026-12-24

### Changed

- **Release targets:** Dropped Intel macOS (`x86_64-apple-darwin`) from release builds, Homebrew formula templates, and `install.sh` (Apple Silicon `aarch64-apple-darwin` plus Linux `x86_64-gnu`, `aarch64-gnu`, and `x86_64-musl` remain).

### Fixed

- **Release workflow:** Fixed tag-to-commit verification in `.github/workflows/release.yml` to query `commits/refs/tags/<tag>` on the GitHub API.

## [0.2.0] - 2026-12-24

### Added

- **`unmatched_data_rights` allowlist mode (`tv-spec`, `tv-adapters`, `tv-cli`)** — Add vault-only `policy.toml` default-deny NDA allowlists (`unmatched_data_rights = "client_nda"`, `allow_repos`, `allow_paths`) with per-session checks across linked cases, all-remote git inspection, strict path canonicalization, and retroactive vetoes in `export` and `improve`.
- **SHA-256-verified [`install.sh`](install.sh)** — Add a POSIX installer verifying `SHA256SUMS.txt`, tar member types, and exact `--version` (with optional `TRACEVAULT_VERIFY_ATTESTATION=1` `gh` provenance verification and musl auto-detection on Linux `x86_64`).
- **`tracevault skills get` and [`skills/tracevault/SKILL.md`](skills/tracevault/SKILL.md)** — Ship a version-matched Agent Skills document teaching external agents safe `search_cases` → `read_case` retrieval, pagination, bare 64-hex `blob_ref` rules, and `<untrusted_case_data>` isolation without touching the vault on disk.
- **`GeminiCliAdapter`** — Read local Gemini CLI JSONL and legacy JSON chats, including subagent recordings, edits, and rewinds.
- **`ZedAdapter`** — Read JSON and zstd-compressed agent threads from a read-only snapshot of Zed's SQLite database.
- **CLI and health checks** — Select `gemini-cli` or `zed` in `discover` and `sync`, or collect by `--gemini-session` or `--zed-thread`. Pass `--gemini-dir` or `--zed-db` to `doctor` to check discovery. The CLI reserves both source names against plugin collisions.
- **Specifications and schemas (`tv-spec`)** — [Open Trajectory Format (RFC-0001)](spec/RFC-0001-open-trajectory-format.md) and [Split-Key CAS Vault (RFC-0002)](spec/RFC-0002-split-key-cas-vault.md) drafts, Rust 2024 10-crate workspace, generated JSON Schemas for manifests, cards, events, and archive policies, and [Kani formal verification proofs](crates/tv-spec/src/kani_proofs.rs) covering classification ratchets, export vetoes, and GC transition guards.
- **Core archive, search, TUI, and stdio MCP (`tv-redact`, `tv-adapters`, `tv-vault`, `tv-index`, `tv-gateway`, `tv-cli`)** — Read-only native adapters for T3, Codex, Claude Code, OpenCode, Gemini CLI, and Zed plus an executable [plugin protocol](docs/plugin-protocol.md) with a runnable [sample adapter](examples/plugins/tracevault-adapter-sample); linear-time redaction gate; post-quantum split-key `age::pq` (ML-KEM-768 + X25519) CAS vault with unified `LocalFsVault`, remote HTTP client (`--vault-url`), and `<vault_home>/config.toml` (`local`, `http`, `s3`, `webdav`, `gdrive` without inline secrets); round-trip verification and `scrub`; SQLite WAL + FTS5 search; `ratatui` TUI; and read-only `rmcp` stdio MCP.
- **CLI workflow & UX commands (`tv-cli`)** — Added `discover` (scan local clients and `PATH` plugins without collecting), `sync` (incremental watermarked collection with `--since`, `--upload`, secondary replication, and `--purge-staging`), `purge-staging` and `upload-and-verify --purge-staging` (safe cleanup of verified staging copies after `RestoreProof`), `completions` (`clap_complete` shell scripts), and `list` masking of `vault_only` metadata by default (`--include-vault-only`).
- **Datasets, failure analysis, and self-hosted daemon (`tv-export`, `tv-improve`, `tv-daemon`)** — Rights-filtered dataset exports (Parquet, ATIF-v1.6, SFT, DPO, RLVR, SWE-bench); failure clustering, Fix Ladder Markdown proposals, and SHA-256 holdout evaluation; headless `tracevaultd` HTTP CAS receiver, secondary ciphertext replication, Streamable HTTP MCP with hot-reload `index.sqlite` inode tracking, and built-in `tracevaultd healthcheck`.
- **Verification, release automation, and community files** — Added [`deny.toml`](deny.toml) (`cargo-deny`), [Kani workflow](.github/workflows/kani.yml), CI hygiene and MSRV (`1.95.0`) jobs in [CI](.github/workflows/ci.yml), `insta` snapshot suites across CLI/TUI/export/improve, 5-target [release workflow](.github/workflows/release.yml) (including `x86_64-unknown-linux-musl`) with `actions/attest-build-provenance` attestations for tarballs and GHCR `tracevaultd` images, `SHA256SUMS.txt`, generated [Homebrew formula](packaging/homebrew/tracevault.rb.tmpl), `cargo-binstall` metadata, [Roadmap](docs/roadmap.md), [VHS demo tape](docs/demo.tape), [Code of Conduct](CODE_OF_CONDUCT.md), GitHub issue/PR templates, and Dependabot.
- **Operations and documentation** — [Architecture](docs/architecture.md), [Privacy and data rights](docs/privacy-and-data-rights.md), [Self-hosting](docs/self-hosting.md), [Security](SECURITY.md), and [Contributing](CONTRIBUTING.md) guides; and hardened [Dockerfile](deploy/Dockerfile), [Docker Compose](deploy/docker-compose.yml), and [systemd unit](deploy/tracevaultd.service).

### Changed

- Replaced the TypeScript/Bun prototype with a pure Rust 2024 workspace using content-addressed split-key `age::pq` storage. Default CLI vault home is `~/.local/share/tracevault`.
- Made `tracevault gc` default to read-only dry-run mode (`--dry-run`); `--execute` remains locked with exit status `2`.
- Modularized crates so every Rust source file under `crates/*/src/` stays at `<= 1000` lines, with streaming ciphertext transfers and bounded memory usage in `tv-daemon` and `tv-export`, plus atomic staging rollback if SQLite indexing fails.

### Fixed

- SQLite snapshots now handle leftover empty journals without creating WAL or shared-memory files beside idle source databases.
- On Unix, `LocalFsVault` now uses shared and exclusive `flock` locks to prevent concurrent readers from racing file replacements.

### Security

- SQLite adapter errors report the failed operation and available result code without echoing database-supplied text.
- **Policy enforcement:** Enforced `exclude_paths` globs during collection (rejecting matching session `cwd`s and redacting matching tool events to `[REDACTED:EXCLUDED_PATH]` with `secret` escalation) and persisted repository `.archive-policy.toml` `allow_export = false` as a monotonic export veto.
- **Scoped daemon tokens & secret delivery:** Added `--write-token-{env,file}` (`/v1/*` only) and `--mcp-read-token-{env,file}` (`/mcp` only, returning `403 Forbidden` on `/v1/*`) alongside legacy `--auth-token-{env,file}`, with non-symlink `0600`/`0400` token file loading for systemd `LoadCredential=` and Docker secrets.
- **Hardened CAS & daemon invariants:** Unified `LocalFsVault` (`0700`/`0600` enforced even on existing paths, parent-dir `fsync`, symlink/hardlink rejection, write-once CAS returning `204` on identical retries and `409 Conflict` on mismatch), `age-encryption.org/v1\n` framing checks on object/ref uploads, 64 KiB JSON proof cap, startup and metadata `sanitized.agekey` recipient binding checks, and `ReloadingIndex` inode/sidecar verification on `index.sqlite` hot reloads.
- **Metadata & prompt-injection hardening:** Blanked `title`, `card_json`, `error_tags_json`, and `sanitized_excerpt` in `index.sqlite` for `vault_only` cases; neutralized both opening and closing `<untrusted_case_data` tags (case and whitespace variants) in `tv-spec`; and installed a `panic::set_hook` terminal guard in `tracevault tui` so raw mode restores cleanly under `panic = "abort"`.
- **Release & dependency isolation:** Enforced separate Cargo release builds for `tv-cli` and `tv-daemon`, dependency-tree checks blocking `raw-custody` and cloud/SSH crates (`russh`, `ssh-key`, `services-sftp`, `services-s3`, `aws-lc`) from `tv-daemon`, and pre-`strip` `nm -C`/`strings` symbol verification ([Release isolation](SECURITY.md#release-isolation)).
- **Keyless receiver & scanner-safe fixtures:** Enabled keyless receiver mode so `tracevaultd` can ingest and store encrypted CAS objects without either private identity, and assembled synthetic token patterns in test suites via compile-time `concat!` to prevent static secret-scanner false positives.

## [0.1.0-ts-prototype] - 2026-12-19

### Added

- Archived `v0.1.0-ts-prototype` tag preserving the initial TypeScript/Bun prototype with linked T3 + Codex collection, restic-backed storage, FTS5 search, an OpenTUI browser, and read-only stdio MCP.
