# TraceVault Roadmap

This roadmap tracks capabilities planned **after** the current `0.2.0-dev` milestone. Everything listed here is **Planned / Post-v0.2** and is not yet implemented in the workspace.

## Planned / Post-v0.2 (Stage 6+)

### 1. Offline model catalog and cost attribution (`anomalyco/models.dev`)

- **Goal:** Normalize heterogeneous client model identifiers into a single `canonical_model_id`, expose context-window limits, and compute per-case and loop-burn cost estimates (`estimated_cost_usd`) inside `tracevault tui` and `tv-improve`.
- **Design constraints:**
  - Based on the MIT-licensed [`anomalyco/models.dev`](https://github.com/anomalyco/models.dev) registry.
  - **Zero network calls by default:** ships/reads an optional local snapshot (`catalog.json` or provider shards) refreshed only on explicit operator command with SHA-256 verification and `If-None-Match` caching.

### 2. Native `ZedAdapter` (Tier-1) and ACP compatibility

- **Goal:** Add a native read-only adapter for Zed coding-agent threads alongside T3, Codex, Claude Code, and OpenCode.
- **Design constraints:**
  - Built on `tv-adapters`'s existing read-only MVCC/WAL SQLite snapshot engine (after inspecting Zed's real on-disk thread database paths and schema evolution).
  - Account for the **Agent Client Protocol (ACP)** as a long-term interoperability standard for connecting coding agents without per-client database reverse-engineering.

### 3. Deterministic simulated LLM driver and simulation testing

- **Goal:** Make both the improvement pipeline and distributed vault invariants deterministically testable in CI without spending live tokens or relying on flaky timing.
- **Planned tracks:**
  - **Simulated LLM driver (`opencode-drive` pattern):** Reproducible mock/recorded LLM driver for a future live `tv-improve` loop (with strict `Proposer != Evaluator` separation on `benchmark_candidate` cases).
  - **Fault-injection simulation (`turmoil` / `anomalyco/tear`):** Deterministic simulation of network partitions, mid-upload crashes between `put_object` and `put_ref`, concurrent `collect` + `vault_only` ratchets, and secondary replication recovery across `tv-vault` and `tracevaultd`.

### 4. Optional native / WASM visual explorer (long horizon)

- **Goal:** Keep the CLI and `ratatui` TUI as the primary, always-available interface, while exploring an optional graphical inspector for long trajectory trees, diffs, and evaluation graphs directly on top of the existing `tv-gateway` and `tv-index` Rust crates.
- **Candidates under consideration:**
  - [`zed-industries/gpui`](https://github.com/zed-industries/gpui) (Apache-2.0, native + WASM).
  - [`anomalyco/rune`](https://github.com/anomalyco/rune) (MIT, headless rendering + accessible element tree for automated agent UI verification).

### 5. Supply-chain hardening, continuous fuzzing, and security audit

- **OSV container & vendored C scanning:** Add `google/osv-scanner` in CI to complement `cargo-deny` across `deploy/Dockerfile` layers and vendored C libraries (`bundled` SQLite, `zstd`). Never enable experimental `--call-analysis=rust` (it runs unsandboxed `build.rs`).
- **Continuous fuzzing:** Integrate `google/clusterfuzzlite` in GitHub Actions to fuzz `tv-redact`, `tv-adapters` parsers (malformed JSONL and external plugin stdout), and `tv-daemon` HTTP routes, followed by an `oss-fuzz` application once public adoption grows.
- **Pre-launch security audit:** Run `google/mantis` locally (`static-only` or `libkrun` microVM on Apple Silicon, exporting SARIF 2.1.0) against `tv-vault`, `tv-daemon`, and `tv-gateway`. Reuse its 3-tier deterministic deduplication with fail-closed fallback as a design reference for `tv-improve` clustering without external embeddings.

### 6. Native `GeminiCliAdapter` (`tv-adapters`)

- **Goal:** Add a read-only JSON adapter for `google-gemini/gemini-cli` local sessions (`~/.gemini/tmp/<project>/chats/`, no WAL complexity), protecting users from Gemini CLI's default 30-day session expiration (after inspecting the live on-disk schema).

### 7. ATIF v2.0 alignment and trajectory evaluation (`tv-export`, `tv-improve`)

- **ATIF v2.0:** Align trajectory exports with Harbor + Google's ATIF v2.0 format (`.atif.jsonl` / `.atif.tar.zst`, unified `Action` records, and TraceVault-specific fields under `extensions["dev.tracevault"]`, verifying schema licensing before embedding).
- **Live holdout evaluation & `Proposer != Evaluator`:**
  - Add tool-trajectory comparison modes (`EXACT` / `IN_ORDER` / `ANY_ORDER`, following the `TrajectoryEvaluator` pattern) and rule/skill trigger measurement (`google/skill-reach`).
  - Support a native Claude provider via official `anthropics/anthropic-sdk-rust` (Apache-2.0) alongside an OpenAI-compatible client, using a 4-stage scenario evaluation loop (`Understanding -> Ideation -> Rollout -> Judgment`, following `safety-research/bloom`).

### 8. Agent Skill, MCP evolution, and OS-sandboxed plugins (`skills/`, `tv-gateway`, `tv-adapters`)

- **Agent Skill (`SKILL.md`):** Ship a compact `SKILL.md` (`anthropics/skills` format) teaching external agents the safe `search_cases -> read_case` workflow, pagination handling, and `<untrusted_case_data>` isolation rules; track **Skills over MCP** and **MCP Tasks** in `rmcp` for `tv-gateway`.
- **OS-sandboxed `PluginAdapter`:** Implement optional OS-level sandboxing for `tracevault-adapter-*` processes following `anthropics/sandbox-runtime` (ASRT) principles — Seatbelt (`sandbox-exec`) on macOS and `bubblewrap` + `seccomp` + network namespace on Linux — enforcing network-denied-by-default and physically blocking read access to `raw.agekey` and the vault directory.
