# TraceVault

Security profiles: core, desktop-cli, infrastructure

Local-first encrypted AI session archive (`tv-cli`, `tv-daemon`, `tv-vault`, `tv-spec`, `tv-export`).

## Verification

- Run `./scripts/check` before every PR (`cargo fmt --check`, `cargo clippy --locked`, schema sync, `cargo-nextest` + `raw-custody` + doctests, static hygiene, Markdown link check, `shellcheck`, `actionlint`, `zizmor --offline`).
- Run `~/Projects/home/shared/bin/project-gate --security` (or `./scripts/check --deep`) on security and release changes (`gitleaks`, `osv-scanner` with [osv-scanner.toml](osv-scanner.toml), `cargo deny check` with [deny.toml](deny.toml)).
- Supply-chain and release integrity: [release.yml](.github/workflows/release.yml) publishes checksums, CycloneDX SBOM (`syft` / `anchore/sbom-action`), and build provenance attestations; `cargo-vet` is available locally for incremental third-party crate audits, and `goss` / `conftest` / `dive` / `crane` cover container verification for [deploy/Dockerfile](deploy/Dockerfile).
- See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for architecture, threat model, and release policy.
