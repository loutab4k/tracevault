# Contributing to TraceVault

This guide covers contributor policy, Rust coding standards, local verification gates, and release-isolation checks for changes to TraceVault. All participants are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

> [!IMPORTANT]
> **Human contributors only.** Using LLMs and coding agents as development tools is completely welcome, but only human contributors may appear as commit authors, co-authors, reviewers, or pull request submitters. Do not add AI or LLM `Co-Authored-By:` trailers or bot accounts to commits — you are personally responsible for understanding, testing, and standing behind every change you submit.

Before making changes, read the [architecture guide](docs/architecture.md) and reproduce behavior against the [synthetic T3 + Codex fixture](fixtures/t3-codex-basic/README.md). For security bugs, follow the [private reporting process](SECURITY.md#reporting-a-vulnerability) instead of opening a public issue.

---

## Prerequisites

- **Rust 1.95 or newer** (Edition 2024; CI tests MSRV `1.95.0` and the pinned toolchain), Cargo, `rustfmt`, Clippy, and a native C toolchain / linker.
- For feature and binary isolation checks on Unix: Bash, `awk`, `nm`, and `strings`.
- Optional local assurance tools used on security-sensitive changes: [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/), [`kani-verifier`](https://model-checking.github.io/kani/), [`cargo-mutants`](https://mutants.rs/), and [`cargo-insta`](https://insta.rs/).
- The [workspace manifest](Cargo.toml) commits [`Cargo.lock`](Cargo.lock) — pass `--locked` on checks and builds.

Always test manually against a fresh temporary `TRACEVAULT_HOME` and synthetic inputs. Never commit real transcripts, client databases, key files, bearer tokens, exports, or identifying local paths in fixtures, screenshots, logs, or pull requests.

---

## Rust conventions

| Rule | Expectation |
| :--- | :--- |
| **Memory safety** | `0 unsafe` across the entire workspace (`unsafe_code = "forbid"` in [`Cargo.toml`](Cargo.toml) and checked in CI hygiene). |
| **Strict lints** | Workspace enables `clippy::pedantic` and warns on missing `Debug`; CI runs with `-D warnings`. |
| **No lint suppressions** | `0` `#[allow(...)]` or `#[expect(...)]` attributes anywhere in source or tests (enforced by CI hygiene) — fix the underlying issue instead. |
| **No panics in code or tests** | `0` `.unwrap()`, `.expect()`, `panic!`, or `dbg!` (`unwrap_used`, `expect_used`, `panic`, and `dbg_macro` are denied at the workspace level). Propagate errors with actionable context and never echo secrets or private input. |
| **File size cap** | Keep every Rust source file under `crates/*/src/` at `<= 1000` lines (enforced by CI hygiene). Split modules cleanly along responsibilities. |
| **Purposeful comments only** | Concise `///` doc comments on public items and brief `//` comments explaining non-obvious security invariants or design constraints are welcome; omit filler or line-by-line narration. |
| **Deterministic tests** | Cover failure paths cleanly without flaky timing assumptions or real user state. Assemble synthetic secret patterns with `concat!` so CI hygiene and static secret scanners stay clean. |
| **Raw-custody isolation** | Keep raw key operations behind `tv-vault`'s non-default `raw-custody` feature. Only `tv-cli` enables it; agent-facing crates use `SanitizedVaultReader`. |

---

## Verify the workspace

Run the core checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml). The second Clippy and test passes explicitly exercise `tv-vault` with `raw-custody`:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p tv-vault --features raw-custody --all-targets -- -D warnings
cargo run --locked -p tv-spec --bin emit-schemas -- --check
cargo test --locked --workspace
cargo test --locked -p tv-vault --features raw-custody
```

### Supply-chain, formal verification, mutation, and snapshot checks

Run these additional checks locally whenever you touch dependencies, `tv-spec`, redaction/gateway logic, or formatted CLI/TUI/export/proposal output:

```sh
# Advisories, bans, licenses, and sources (configured in deny.toml)
cargo deny --locked --all-features check advisories bans licenses sources

# Formal verification of classification ratchet, export veto, and GC transition invariants
cargo kani -p tv-spec

# Mutation testing on core policy, redaction, and gateway crates
cargo mutants -p tv-spec -p tv-redact -p tv-gateway
```

### Snapshot testing (`insta`)

CLI `--help`, `ratatui` TUI rendering, dataset exports, and Fix Ladder proposals include [`insta`](https://insta.rs/) snapshots under `crates/*/tests/snapshots/`. By default `cargo test` runs with `INSTA_UPDATE=no` so any unintended output drift fails immediately. When an output change is intentional, inspect and accept the diff explicitly before committing:

```sh
INSTA_UPDATE=unseen cargo test --locked --workspace
cargo insta review
```

(Or set `INSTA_UPDATE=always` on the targeted test and inspect `git diff -- crates/*/tests/snapshots/` carefully.)

### Updating JSON Schemas

[`emit-schemas`](crates/tv-spec/src/bin/emit_schemas.rs) verifies that committed schemas match the Rust types in `tv-spec`:

- [`spec/schemas/case-manifest.schema.json`](spec/schemas/case-manifest.schema.json)
- [`spec/schemas/case-card.schema.json`](spec/schemas/case-card.schema.json)
- [`spec/schemas/event-span.schema.json`](spec/schemas/event-span.schema.json)
- [`spec/schemas/archive-policy.schema.json`](spec/schemas/archive-policy.schema.json)

When making an intentional schema change, regenerate them, review the diff, and re-run the full verification suite:

```sh
cargo run --locked -p tv-spec --bin emit-schemas
```

---

## Verify release isolation

Check that none of the four non-raw crates depend on `raw-custody`, and that `tv-daemon` never pulls in cloud or SSH transport crates (every invocation must print a non-empty tree with zero forbidden matches):

```bash
(
  set -euo pipefail
  for package in tv-gateway tv-export tv-improve tv-daemon; do
    echo "Checking $package"
    cargo tree --locked -p "$package" -e features -f '{p} {f}' |
      awk -v package="$package" '
        /raw-custody/ { print; bad = 1 }
        package == "tv-daemon" && /russh|ssh-key|services-sftp|services-s3|aws-lc/ { print; bad = 1 }
        END { exit bad || !NR }
      '
  done
)
```

> [!IMPORTANT]
> **Build `tv-cli` and `tv-daemon` in separate Cargo invocations.** A combined workspace or multi-package release build can unify `tv-vault` features and link `raw-custody` into `tracevaultd`. Workspace checks and tests are fine for development, but their build artifacts are unsuitable for distribution. Keep this separation in [`.github/workflows/release.yml`](.github/workflows/release.yml) and any downstream packaging.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Then run the [`nm -C` and `strings` checks](SECURITY.md#release-isolation) on the unstripped `target/release/tracevaultd` binary before any `strip` step — a dependency tree check alone cannot verify what was compiled into a binary artifact.

---

## Pull request checklist

- [ ] Describe a reproducible input, expected result, and observed behavior.
- [ ] Add focused regression tests (and review any `insta` snapshot diffs) for behavior changes, noting platform limits.
- [ ] Pass `rustfmt`, both Clippy passes, `emit-schemas --check`, both test suites, and `cargo deny check`.
- [ ] Run `cargo kani -p tv-spec` and/or `cargo mutants -p tv-spec -p tv-redact -p tv-gateway` when modifying policy, state transitions, redaction, or gateway code.
- [ ] Verify `0 unsafe`, `0 #[allow]`/`#[expect]`, `0` `.unwrap()`/`.expect()`/`panic!`/`dbg!`, and `<= 1000` LOC per source file under `crates/*/src/`.
- [ ] Verify all four non-raw dependency trees and inspect the separately built unstripped `tracevaultd` binary.
- [ ] Confirm fixtures, tests, and diagnostics contain only synthetic, non-identifying data (assemble synthetic token patterns with `concat!`).
- [ ] Update affected docs, JSON schemas, and [`CHANGELOG.md`](CHANGELOG.md).
- [ ] Call out compatibility, migration, key-custody, or [data-rights](docs/privacy-and-data-rights.md) impacts.
