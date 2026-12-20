# Contributing to TraceVault

This guide covers contributor policy, Rust coding standards, local verification gates, and release-isolation checks for changes to TraceVault.

> [!IMPORTANT]
> **Human contributors only.** Using LLMs and coding agents as development tools is completely welcome, but only human contributors may appear as commit authors, co-authors, reviewers, or pull request submitters. Do not add AI or LLM `Co-Authored-By:` trailers or bot accounts to commits — you are personally responsible for understanding, testing, and standing behind every change you submit.

Before making changes, read the [architecture guide](docs/architecture.md) and reproduce behavior against the [synthetic T3 + Codex fixture](fixtures/t3-codex-basic/README.md). For security bugs, follow the [private reporting process](SECURITY.md#reporting-a-vulnerability) instead of opening a public issue.

---

## Prerequisites

- **Rust 1.95 or newer** (Edition 2024), Cargo, `rustfmt`, Clippy, and a native C toolchain / linker.
- For feature and binary isolation checks on Unix: Bash, `awk`, `nm`, and `strings`.
- The [workspace manifest](Cargo.toml) commits [`Cargo.lock`](Cargo.lock) — pass `--locked` on checks and builds.

Always test manually against a fresh temporary `TRACEVAULT_HOME` and synthetic inputs. Never commit real transcripts, client databases, key files, bearer tokens, exports, or identifying local paths in fixtures, screenshots, logs, or pull requests.

---

## Rust conventions

| Rule | Expectation |
| :--- | :--- |
| **Memory safety** | `unsafe_code = "forbid"` across the entire workspace. |
| **Strict lints** | Workspace enables `clippy::pedantic` and warns on missing `Debug`; CI runs with `-D warnings`. |
| **No lint suppressions** | Zero `#[allow(...)]` or `#[expect(...)]` attributes in source or tests — fix the underlying issue instead. |
| **No panics in code or tests** | No `.unwrap()`, `.expect()`, `panic!`, or `dbg!`. Propagate errors with actionable context and never echo secrets or private input. |
| **Deterministic tests** | Cover failure paths cleanly without flaky timing assumptions or real user state. |
| **Raw-custody isolation** | Keep raw key operations behind `tv-vault`'s non-default `raw-custody` feature. Only `tv-cli` enables it; agent-facing crates use `SanitizedVaultReader`. |

---

## Verify the workspace

Run the same checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml). The second Clippy and test passes explicitly exercise `tv-vault` with `raw-custody`:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p tv-vault --features raw-custody --all-targets -- -D warnings
cargo run --locked -p tv-spec --bin emit-schemas -- --check
cargo test --locked --workspace
cargo test --locked -p tv-vault --features raw-custody
```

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

Check that none of the four non-raw crates depend on `raw-custody` (every invocation must print a non-empty tree with zero matches):

```bash
(
  set -euo pipefail
  for package in tv-gateway tv-export tv-improve tv-daemon; do
    echo "Checking $package"
    cargo tree -p "$package" -e features --locked -f '{p} {f}' |
      awk '/raw-custody/ { exit 1 } END { if (!NR) exit 1 }'
  done
)
```

> [!IMPORTANT]
> **Build `tv-cli` and `tv-daemon` in separate Cargo invocations.** A combined workspace or multi-package release build can unify `tv-vault` features and link `raw-custody` into `tracevaultd`. Workspace checks and tests are fine for development, but their build artifacts are unsuitable for distribution. Keep this separation in [`.github/workflows/release.yml`](.github/workflows/release.yml) and any downstream packaging.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Then run the [binary symbol and string checks](SECURITY.md#release-isolation) on `target/release/tracevaultd` — a dependency tree check alone cannot verify what was compiled into a binary artifact.

---

## Pull request checklist

- [ ] Describe a reproducible input, expected result, and observed behavior.
- [ ] Add focused regression tests for behavior changes and note any platform limits.
- [ ] Pass `rustfmt`, both Clippy passes, `emit-schemas --check`, and both test suites.
- [ ] Verify all four non-raw dependency trees and inspect the separately built `tracevaultd` binary.
- [ ] Confirm fixtures, tests, and diagnostics contain only synthetic, non-identifying data (assemble synthetic token patterns with `concat!` so static secret scanners do not trigger false positives).
- [ ] Update affected docs, JSON schemas, and [`CHANGELOG.md`](CHANGELOG.md).
- [ ] Call out compatibility, migration, key-custody, or [data-rights](docs/privacy-and-data-rights.md) impacts.
