# TraceVault Roadmap

**Product priority:** TraceVault exists first and foremost to accumulate high-value trajectory data and recursively improve LLMs. This roadmap is ordered for **minimum friction and fastest time to a daily-usable working loop** — everything not on that critical path is explicitly deferred to later phases.

## Already Shipped in `0.2.0-dev`

- **Six Tier-1 read-only adapters + Tier-2 plugin protocol:** `T3Adapter`, `CodexAdapter`, `ClaudeAdapter`, `OpenCodeAdapter`, [`GeminiCliAdapter`](../crates/tv-adapters/src/gemini_cli.rs) (JSONL + legacy JSON replay, subagents), and [`ZedAdapter`](../crates/tv-adapters/src/zed.rs) (read-only SQLite snapshot, JSON + zstd).
- **Security & storage core:** Linear-time redaction (`tv-redact`), split-key post-quantum CAS vault (`tv-vault`), FTS5 SQLite index + LRU cache (`tv-index`), `<untrusted_case_data>` gateway & stdio MCP (`tv-gateway`), self-hosted `tracevaultd` daemon, and CLI + `ratatui` TUI (`tv-cli`).
- **Baseline export & improvement:** Parquet/ATIF-v1.6/SFT/DPO/RLVR/SWE-bench exports (`tv-export`) and deterministic failure clustering, Fix Ladder drafts, and holdout splits (`tv-improve`).

---

## Phase 1 — Working Daily Loop (Minimum Friction, Next)

Goal: accumulate real trajectories automatically with zero daily friction and run an end-to-end, measurable recursive LLM improvement loop.

### 1.1 Zero-friction production rollout & isolated development (`tv-cli`, `skills/`)

- **Prod vs. dev isolation & pinned releases:** Run daily archival from a pinned `stable` release binary installed through a declarative package manager (Homebrew formula or `mise` GitHub release with SHA-256 + `gh attestation verify` and instant version rollback, borrowing the channel/rollback discipline without a custom release service or self-updater) writing to `~/.local/share/tracevault`, while all active development and tests use ephemeral `--vault-home` directories or read-only snapshots of eligible `own_open`/`own_private` cases — never opening the live archive for writes from WIP branches.
- **Fail-closed policies before autopilot:** Seed `~/.local/share/tracevault/policy.toml` (`own_private`, `allow_export = false`) and drop `.archive-policy.toml` (`data_rights = "client_nda"`) into client/NDA repos once, so automated collection can never leak sensitive work into FTS5, exports, or `tv-improve`.
- **Silent background ingestion (`launchd`/cron):** Run `~/.local/bin/tracevault sync --upload --purge-staging` (optionally with `--secondary-dir`) every ~2 hours at low I/O priority so trajectories accumulate automatically before client retention expires (such as Gemini CLI's 30-day window) without blocking active agents or colliding with manual `tracevault tui` sessions.
- **Reversible upgrades:** Snapshot `index.sqlite` before schema migrations and surface compatibility checks in `doctor` so stable binary upgrades remain one-command and instantly reversible.
- **Agent Skill (`SKILL.md` + `tracevault skills get`):** Ship a compact `skills/tracevault/SKILL.md` (`skills.sh` / `npx skills add loutab4k/tracevault` compatible) and a built-in `tracevault skills get` subcommand that prints the version-matched skill directly from the installed binary, teaching external agents the safe `search_cases -> read_case` workflow, pagination handling, and `<untrusted_case_data>` isolation rules without stale docs.

### 1.2 Recursive improvement core (`tv-improve`)

- **Trajectory & trigger scoring:** Add deterministic tool-trajectory comparison modes (`EXACT` / `IN_ORDER` / `ANY_ORDER`, following `TrajectoryEvaluator`) and rule/skill trigger measurement (`google/skill-reach`).
- **Deterministic simulated driver (`opencode-drive` pattern):** Add a reproducible mock/recorded LLM driver so the full improvement pipeline runs in CI with zero live tokens and zero timing flakiness.
- **Fault-isolated, tamper-resistant `Proposer != Evaluator` loop:** Implement the 4-stage scenario evaluation loop (`Understanding -> Ideation -> Rollout -> Judgment`, following `safety-research/bloom`) over `benchmark_candidate` / searchable cases combining two grading invariants:
  - `NeMo Gym v0.7.0` fault isolation — separate run orchestration from the agent loop, record infrastructure failures as neutral facts, and save partial checkpoints so environment faults never corrupt rule scores.
  - `vercel-labs/agent-eval` anti-tampering — enforce protected grading paths (`protectedPaths`) and a separate verifier over a clean read-only baseline snapshot so evaluated agents cannot edit tests, fixtures, or grading scripts to fake a passing score.
- **One OpenAI-compatible client first:** Drive live local and remote runs through a single OpenAI-compatible HTTP client — covering local Apple Silicon `ml-explore/mlx` (`mlx_lm.server`, external outer loop, not a core dependency) and hosted providers without maintaining multiple vendor SDKs up front.

### 1.3 Training-ready export & cost attribution (`tv-export`, `tv-spec`, `tv-improve`, `tv-cli`)

- **ATIF v2.0 & downstream RL/eval/observability compatibility:** Add Harbor + Google ATIF v2.0 exports (`.atif.jsonl` and `.atif.tar.zst`, unified `Action` records, TraceVault metadata under `extensions["dev.tracevault"]`, verifying schema licensing before embedding) targeting `Harbor`, `Arize Phoenix` (`upload_atif_trajectories_as_spans` for zero-effort OpenTelemetry span visualization), `NVIDIA-NeMo/Gym` (`gym eval reverify` to recompute rewards without re-running inference), and `NVIDIA-NeMo/RL` (GRPO/LoRA post-training), plus local MLX LoRA/DoRA fine-tuning before dedicated GPU hardware.
- **Offline model catalog & cost attribution (`anomalyco/models.dev`):** Normalize model IDs into `canonical_model_id`, expose context-window limits, and compute `estimated_cost_usd` and loop-burn efficiency inside `tv-improve` and `tracevault tui` using an MIT-licensed local snapshot (`catalog.json` / provider shards) with **zero network calls by default** and explicit operator refresh verified by SHA-256 + `If-None-Match`.
- **Event-level sanitized FTS5 search (`tv-index`, `tv-gateway`, `tv-cli`):** Extend retrieval beyond card summaries and truncated excerpts with a bounded FTS5 index over sanitized event bodies (`search_events` returning matching `(case_id, seq, snippet)` wrapped in `<untrusted_case_data>`, strictly excluding `client_nda`/`secret`/`vault_only` cases and purging on reclassification). Measure recall gain vs. SQLite index growth on real archives before enabling by default; do **not** expose raw agent-written SQL over `index.sqlite` to preserve NDA metadata isolation and query resource bounds.

---

## Phase 2 — Production Trust & Safe Expansion (After Phase 1 Proves Value)

Goal: harden untrusted execution, add cloud-free privacy auditing, and lock down supply-chain and parser security once the core loop is delivering value.

### 2.1 OS-sandboxed `PluginAdapter` & isolated patch verification (`tv-adapters`, `tv-improve`)

- **Pure-Rust plugin sandbox (`openai/codex` architecture):** Run `tracevault-adapter-*` processes inside OS-level sandboxing — Seatbelt on macOS, `bubblewrap` + `seccomp` + Landlock on Linux, and the Windows sandbox — enforcing network-denied-by-default, strict fail-closed refusal (no unsafe fallback when sandboxing is unavailable), path-substitution protection, and physical read denial for `raw.agekey` and the vault directory.
- **Isolated `Fix Ladder` verification on macOS (`apple/container`):** Add an optional external patch-verification runner built on `apple/container` (`Containerization`) — one isolated Linux VM per run with a network allowlist and no Docker dependency.

### 2.2 Cloud-free NDA audit & native Claude provider (`tv-improve`, `tv-redact`)

- **Local policy/NDA second-tier audit:** Allow wiring local open-weights `openai/gpt-oss-safeguard-20b` (Apache-2.0) as an optional second-tier check for `client_nda` leaks and policy compliance without sending cases to external APIs.
- **Native Claude provider:** Add official `anthropics/anthropic-sdk-rust` (Apache-2.0) alongside the OpenAI-compatible client for teams running Claude directly as Proposer or Evaluator.

### 2.3 Supply-chain hardening, continuous fuzzing & security audit

- **OSV container & vendored C scanning:** Add `google/osv-scanner` in CI across `deploy/Dockerfile` layers and vendored C libraries (`bundled` SQLite, `zstd`), without experimental `--call-analysis=rust` (runs unsandboxed `build.rs`).
- **Continuous fuzzing:** Integrate `google/clusterfuzzlite` in GitHub Actions for `tv-redact`, `tv-adapters`, and `tv-daemon` HTTP routes, followed by `oss-fuzz` once public adoption grows.
- **Pre-launch security audit:** Run `google/mantis` locally (`static-only` or `libkrun` microVM on Apple Silicon, SARIF 2.1.0) against `tv-vault`, `tv-daemon`, and `tv-gateway`, reusing its 3-tier deterministic deduplication with fail-closed fallback as a clustering reference.

---

## Phase 3 — Scale, Interop & Optional Surfaces (Deferred Until Needed)

Items kept intentionally out of the critical path until real usage demands them:

- **Distributed fault-injection simulation (`turmoil` / `anomalyco/tear`):** Deterministically simulate network partitions, mid-upload crashes between `put_object` and `put_ref`, concurrent `collect` + `vault_only` ratchets, and secondary replication recovery across `tv-vault` and `tracevaultd`.
- **Gateway secret boundary & MCP evolution (`tracevaultd`, `tv-gateway`):** Follow the `OpenShell` (formerly NVIDIA, now CNCF Sandbox) principle of injecting credentials strictly at the gateway boundary so agent processes can never physically observe real secrets; track **Skills over MCP** and **MCP Tasks** in `rmcp`.
- **Agent Client Protocol (ACP) interoperability:** Standardize session capture with ACP-speaking clients to reduce per-client storage adapters over time.
- **Optional native / WASM visual explorer:** Keep CLI and `ratatui` TUI primary; explore [`zed-industries/gpui`](https://github.com/zed-industries/gpui) (Apache-2.0) or [`anomalyco/rune`](https://github.com/anomalyco/rune) (MIT) for graphical inspection of long trajectory trees and evaluation graphs.

---

## Explicit Non-Goals (Excluded from Core Rust Crates)

- Do **not** add to `crates/` dependencies or plan into the Rust core: `NVIDIA-NeMo/Curator`, Apple `Foundation Models` / `Evaluations`, `apple/pkl` (configuration remains `TOML`), `openai/openai-agents-python`, or embedded Swift/Python runtimes.
- Do **not** add vector databases, knowledge-graph memory layers, or write-time / "sleep-time" LLM memory consolidation: keep immutable sanitized logs with deterministic indexing and query-time retrieval, and keep `re-distill` deterministic.
