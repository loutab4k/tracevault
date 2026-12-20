# Contributing to TraceVault

**Human contributors only.** Using LLMs and coding agents as development
tools is completely fine, but only human contributors may appear as commit
authors, co-authors, reviewers or pull request submitters. Do not add AI or
LLM `Co-Authored-By:` trailers or bot accounts to commits; you are personally
responsible for understanding, testing and standing behind every change you
submit.

Start with the [architecture](docs/architecture.md) and reproduce the behavior
using the [synthetic session](fixtures/t3-codex-basic/README.md). For a security
issue, follow the [private reporting process](SECURITY.md) before sharing details.

## Development environment

Use Rust **1.95 or newer**, Cargo, rustfmt, Clippy and a native linker with a
C toolchain. The [workspace](Cargo.toml) uses edition 2024 and commits
[Cargo.lock](Cargo.lock). Run the following checks from the workspace root.
The shell examples for feature and binary inspection use Bash, `awk`, `nm`
and `strings`.

Use a fresh `TRACEVAULT_HOME` and synthetic inputs for manual checks.
Avoid real client databases, identity files, tokens, exports and local
paths in fixtures, screenshots, logs and pull requests.

## Rust conventions

- Keep `unsafe_code = "forbid"`. The workspace warns on missing `Debug`
  implementations and enables `clippy::pedantic`. CI treats warnings as
  errors. Preserve the workspace lint configuration.
- Use no `.unwrap()`, `.expect()`, `panic!` or `dbg!` in Rust code,
  including tests. Propagate errors and give callers enough context to act
  without echoing private input.
- Keep source free of `#[allow]` and `#[expect]` lint suppressions. Fix the
  cause of the warning. Keep tests deterministic and exercise failure paths.
- Keep raw key operations gated in `tv-vault`. The only workspace consumer
  that enables `raw-custody` is `tv-cli`. Use the narrow sanitized reader
  for agent-facing code.

## Verify the workspace

These commands mirror the [CI workflow](.github/workflows/ci.yml). The
second Clippy and test passes exercise `tv-vault` explicitly with raw custody.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p tv-vault --features raw-custody --all-targets -- -D warnings
cargo run --locked -p tv-spec --bin emit-schemas -- --check
cargo test --locked --workspace
cargo test --locked -p tv-vault --features raw-custody
```

The [schema emitter](crates/tv-spec/src/bin/emit_schemas.rs) compares
generated JSON with the committed [manifest](spec/schemas/case-manifest.schema.json),
[card](spec/schemas/case-card.schema.json), [event](spec/schemas/event-span.schema.json)
and [policy](spec/schemas/archive-policy.schema.json) schemas. For an
intentional schema change, regenerate them with the command below, review
the diff and rerun the checks above.

```sh
cargo run --locked -p tv-spec --bin emit-schemas
```

## Verify release isolation

Inspect each dependency tree in a separate invocation. The explicit feature
list also exposes features enabled directly on a package. Every command
must succeed with a nonempty tree and zero `raw-custody` matches.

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

**Always build `tv-cli` and `tv-daemon` in separate Cargo invocations.**
A workspace or multi-package release build can unify `tv-vault` features
and link raw custody into the server. Workspace checks and tests are useful
for development, but their artifacts are unsuitable for distribution.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Run the [binary symbol and string checks](SECURITY.md) against the resulting
`target/release/tracevaultd`. The dependency tree alone cannot establish
which features were compiled into a particular binary. Keep this separation
in the [release workflow](.github/workflows/release.yml) and downstream
packaging.

## Pull request checklist

- [ ] Describe a reproducible input, the expected result and the observed behavior.
- [ ] Include a focused regression test for behavior changes and mention any platform limits.
- [ ] Run formatting, both Clippy passes, schema verification and both test passes.
- [ ] Verify all four dependency trees and inspect the separately built daemon.
- [ ] Check that fixtures and diagnostics contain only synthetic, non-identifying data.
- [ ] Update affected documentation, schema files and the [unreleased changelog](CHANGELOG.md).
- [ ] Call out compatibility, migration, custody or [data rights](docs/privacy-and-data-rights.md) implications.
