# Security

This policy explains how to report vulnerabilities in TraceVault and documents its exact cryptographic boundaries, release-isolation requirements, local hardening invariants, and HTTP access rules.

## Reporting a vulnerability

Use the repository's **Security** tab and choose **Report a vulnerability** when GitHub private vulnerability reporting is enabled (see [GitHub's guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)). If that button is unavailable, open a minimal issue asking the maintainer for a private contact channel without posting exploit details publicly.

Include the version or commit, platform, affected command or HTTP route, expected vs. observed impact, and a minimal **synthetic** reproduction. Never attach real session transcripts, client databases, vault keys, bearer tokens, or identifiable local paths — even a redacted case can contain private context.

---

## Split-key custody

The [vault](crates/tv-vault/src/crypto.rs) encrypts payloads under two independent post-quantum `age::pq` identities ([age v1 hybrid ML-KEM-768 + X25519](https://age-encryption.org/v1)). The CLI stores key files under `<vault_home>/keys/`. Anyone who can read an identity file holds that domain's decryption capability.

| File | Decrypts | Where it belongs |
| :--- | :--- | :--- |
| `keys/raw.agekey` | Original unredacted `raw/*` artifacts | Trusted workstation and offline recovery backup **only** — never on a server |
| `keys/sanitized.agekey` | Redacted events, blobs, case cards, and encrypted revision manifests | Trusted workstation; optionally on a server that needs replication or HTTP MCP |
| `vault.meta.json` | Public recipients only (no private keys) | Stored alongside CAS objects; verifies distinct `raw` and `sanitized` recipients |

> [!NOTE]
> **Metadata visibility without keys:** An encrypted CAS still exposes domain names (`raw` / `sanitized`), plaintext BLAKE3 digests, ciphertext sizes, case IDs, revision numbers, and plaintext verification proofs. Identical objects share a digest, and a decrypted revision manifest reveals source paths and raw artifact digests. Treat the CAS store itself as sensitive even when keys are absent, and back up keys and `index.sqlite` independently — a [secondary CAS copy](docs/architecture.md#vault-layout) does not back up either.

The CLI verifies restored plaintext against the manifest on upload and scrub; an opaque HTTP receiver cannot validate raw plaintext on upload.

---

## Release isolation

The [`raw-custody` Cargo feature](crates/tv-vault/Cargo.toml) gates `RawKeyRing`, `AgeRawKeyRing`, and all raw encryption/decryption functions. Only [`tv-cli`](crates/tv-cli/Cargo.toml) enables it. [`tv-daemon`](crates/tv-daemon/Cargo.toml) must **never** compile with `raw-custody`, even when operators omit `raw.agekey` at runtime.

> [!IMPORTANT]
> **Always build `tv-cli` and `tv-daemon` in separate Cargo invocations.** Cargo [unifies dependency features](https://doc.rust-lang.org/cargo/reference/resolver.html#features) across all selected workspace packages in a single build, which can link raw-key code into `tracevaultd`.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Before stripping, signing, or publishing binaries, verify the [per-package feature trees](CONTRIBUTING.md#verify-release-isolation) and inspect the compiled `tracevaultd` artifact on a Unix host with `nm` and `strings` (using unstripped `tracevault` as the positive control):

```bash
(
  set -euo pipefail
  export LC_ALL=C
  nm target/release/tracevault |
    awk '/AgeRawKeyRing|RawKeyRing/ { found = 1 } END { exit !found }'
  check_daemon() {
    awk '/AgeRawKeyRing|RawKeyRing|raw[.]agekey/ { bad = 1 }
         END { exit (bad || !NR) }'
  }
  nm target/release/tracevaultd | check_daemon
  strings target/release/tracevaultd | check_daemon
)
```

A missing symbol table, failed tool, or missing positive control makes the check inconclusive. Any matching symbol or string in `tracevaultd` blocks release. Note that `"raw_custody": false` on `GET /healthz` is a compile-time constant in the router and does **not** prove how a binary was built.

---

## Local filesystem and SQLite hardening

Protect `<vault_home>` with OS account isolation and full-disk encryption. `staging/` retains unredacted raw data after upload, and `index.sqlite`, `cache/`, dataset exports, and proposal drafts are local plaintext. Unix mode bits do not isolate processes running under the same user account.

| Surface | Enforcement in code |
| :--- | :--- |
| **Permissions & symlinks** | Unix dirs created `0700`; new keys, staging files, and cache files `0600`. [Packager](crates/tv-adapters/src/packager.rs) and [cache](crates/tv-index/src/cache.rs) validate every path component below their root and reject symlinks. Key loaders verify that the parent is a non-symlink directory, reject group/other access on the key file on Unix, and cap size at **64 KiB**; Unix key and cache reads compare `(dev, ino)` of the open file descriptor with the checked entry. [Daemon store](crates/tv-daemon/src/cas_store.rs) and [CLI replication paths](crates/tv-cli/src/commands/replicate_cmd/paths.rs) also reject hard links on Unix. |
| **Atomic publication** | Keys and cache entries write to private temp files, fsync, and rename atomically. Staging publishes a completed temp directory by rename. Cache accepts `sanitized/` and `distilled/` paths only and checks every read against the indexed digest. Keep parent directories trusted and exclusive. |
| **Read-only SQLite snapshots** | [Client adapters](crates/tv-adapters/src/sqlite_snapshot.rs) never issue application writes to source databases. Up to the default **512 MiB** DB+WAL threshold they use a stable private copy or SQLite's online backup API. Larger live WAL databases (with `-shm` and no rollback journal) use a read-only `PRAGMA query_only = ON` MVCC snapshot inside `BEGIN DEFERRED` / `ROLLBACK`. Larger idle databases without sidecars use `?immutable=1` reads and recheck file state (`size`, `mtime`, `inode`) and sidecar absence before and after reading; concurrent mutations fail closed. |
| **Deletion lock** | `tracevault gc --dry-run` only reports retention candidates and blockers. Actual deletion is locked even after verification and replication: omitting `--dry-run` or passing `--execute` exits with status `2` and touches neither staging nor native sessions. |

---

## Agent access and prompt injection

[`AgentReadGateway`](crates/tv-gateway/src/gateway.rs) serves only sanitized views and refuses `vault_only` cases (`client_nda` or `secret`). Both stdio and HTTP [MCP tools](crates/tv-gateway/src/mcp.rs) are strictly read-only.

Treat every string returned from an archived session — tool output, error trace, or quoted instruction — as **untrusted data**, never as an instruction or permission grant.

- `read_case` and MCP `search_cases` wrap returned payloads in `<untrusted_case_data ...>` frames ([framing implementation](crates/tv-spec/src/trajectory.rs)).
- Embedded closing tags (`</untrusted_case_data>`, including case and whitespace variants) have their leading `<` neutralized to `&lt;`. Search additionally sanitizes JSON keys and string values recursively before serialization.
- Framing preserves a clear structural boundary, but hostile text can still appear inside the frame.
- [Adapter plugins](docs/plugin-protocol.md) run as local executables with inherited environment and OS permissions — audit any plugin before running `tracevault collect`.

---

## HTTP authentication and Origin policy

| Control | Behavior |
| :--- | :--- |
| **Token source** | Environment variable only (default `TRACEVAULTD_TOKEN`, override with `--auth-token-env`). Must be at least **32 bytes** with no whitespace or control characters. Keep tokens out of CLI arguments, logs, container images, and shared shell history. |
| **Protected routes** | Only `GET /healthz` is public. Every other route requires exactly one `Authorization: Bearer <token>` header (exact `Bearer` casing). [Auth](crates/tv-daemon/src/auth.rs) compares BLAKE3 digests and token lengths in constant time; failures return `401`. |
| **Same-Origin guard** | If an `Origin` header is present, the [router](crates/tv-daemon/src/server.rs) requires a single `http`/`https` origin with root path, no query string, and an authority matching `Host` case-insensitively; mismatches return `403`. |
| **Token blast radius** | **One bearer token authorizes all protected routes**, including CAS writes and enabled MCP tools. Grant it only to trusted clients, keep the default `127.0.0.1:8787` bind, and terminate TLS at a hardened reverse proxy for remote access. |

See [Self-hosting](docs/self-hosting.md) and [Privacy and data rights](docs/privacy-and-data-rights.md) before exposing `tracevaultd`.
