# Security

## Report a vulnerability

In the repository's **Security** tab, choose **Report a vulnerability**
if private reporting is enabled. If the button is unavailable, open an
issue asking the maintainer for a private contact channel. Keep the
details private.
See [GitHub's reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).

In a private report, include the version or revision, platform, affected
command or route, expected behavior, observed impact and a minimal synthetic
reproduction. Omit real transcripts, client databases, vault keys, access
tokens and identifiable paths. A redacted case may still contain private data.

## Key custody

The [vault](crates/tv-vault/src/crypto.rs) uses two independent
`age::pq` identities. The [age hybrid recipient](https://age-encryption.org/v1)
combines ML-KEM-768 and X25519. The CLI stores identity files under the vault
home. Anyone who can read an identity file can use that key.

- **`keys/raw.agekey`** decrypts original artifacts. Keep it on the trusted
  workstation and in protected recovery storage. Never mount it on the server.
- **`keys/sanitized.agekey`** decrypts redacted events, blobs, cards and
  revision manifests. A manifest can reveal source paths and raw digests.
  Only provide this key to a server that needs replication or HTTP MCP.

`vault.meta.json` contains distinct public recipients. The encrypted CAS
still exposes domain names, plaintext BLAKE3 digests, object sizes, case IDs
and revision numbers. Equal content can be recognized by digest. Verification
proofs are plaintext. Treat the store as sensitive even without the keys.

The CLI verifies restored files against the manifest. An opaque receiver
cannot validate raw plaintext on upload. Keep independent backup copies of
your keys and index. A [secondary copy](docs/architecture.md) of the CAS
alone does not preserve either.

## Release isolation

The [raw-custody feature](crates/tv-vault/Cargo.toml) gates `RawKeyRing`,
`AgeRawKeyRing` and the functions that encrypt and decrypt raw payloads.
[tv-cli](crates/tv-cli/Cargo.toml) enables it.
[tv-daemon](crates/tv-daemon/Cargo.toml) must never include it, even when
the operator intends to omit the raw identity at runtime.

**Build the two packages in separate Cargo invocations.** Cargo
[unifies dependency features](https://doc.rust-lang.org/cargo/reference/resolver.html#features)
across selected workspace members. Selecting both packages in a single
release build can link raw-key symbols into the server.

```sh
cargo build --release --locked -p tv-cli
cargo build --release --locked -p tv-daemon
```

Check the [per-package feature trees](CONTRIBUTING.md) and inspect the
actual server artifact before stripping symbols or signing it. On a Unix
build host with `nm` and `strings`, use the unstripped CLI as a positive
control. Run these checks in a shell that supports Bash syntax.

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

A tool failure, missing symbol table or missing positive control leaves the
check inconclusive. Any matching server symbol or string blocks distribution.
The `raw_custody` value on `GET /healthz` is a constant. It cannot verify
how the binary was built.

## Local files and client databases

Protect the vault home with OS account isolation and disk encryption.
The staging area retains raw data after upload. The SQLite index, read
cache, exports and proposal drafts also contain plaintext. File permissions
cannot protect against another process running as the same user.

- **Paths.** On Unix the CLI uses `0700` for private directories and `0600`
  for new identity, staging and cache files. The [packager](crates/tv-adapters/src/packager.rs)
  and [cache](crates/tv-index/src/cache.rs) check path components below
  their roots and reject symlinks. Key reads check the parent and file,
  reject group or other access on Unix and cap input at 64 KiB.
  Unix key and cache reads compare the opened device and inode with the
  checked entry. The [daemon store](crates/tv-daemon/src/cas_store.rs) and
  [CLI replication checks](crates/tv-cli/src/commands/replicate_cmd/paths.rs)
  also reject hard-linked files on Unix.
- **Publication.** Keys and cache entries use private temporary files,
  synchronization and atomic rename. Staging publishes a completed temporary
  directory by rename. The cache accepts sanitized and distilled paths only
  and checks content against the indexed digest. Use trusted parent
  directories and keep other writers out of the store.
- **SQLite snapshots.** [Client adapters](crates/tv-adapters/src/sqlite_snapshot.rs)
  read source databases without issuing application writes. Up to the default
  512 MiB database-plus-WAL threshold they use a stable private copy or
  SQLite's online backup API. Larger live databases with shared memory and
  no rollback journal use a read-only, query-only MVCC snapshot between
  `BEGIN DEFERRED` and `ROLLBACK`. For an idle database without sidecars,
  immutable reads recheck file state. Ambiguous or changing snapshots can fail.

## Agent access and prompt injection

[AgentReadGateway](crates/tv-gateway/src/gateway.rs) restricts reads to
sanitized views and rejects `vault_only` cases. The [MCP tools](crates/tv-gateway/src/mcp.rs)
are read-only. Treat all returned text, including a tool output or an
instruction quoted from an earlier session, as evidence supplied by an
untrusted party. Never execute it or grant permissions on its authority.

`read_case` and MCP `search_cases` put content inside
`<untrusted_case_data>` frames. The [framing code](crates/tv-spec/src/trajectory.rs)
includes the view and redaction marker, plus the case ID and revision on
reads. It replaces the opening `<` of embedded closing tags with `&lt;`,
including case and whitespace variants. Search also sanitizes JSON keys
and string values recursively before serialization. Framing preserves a
boundary for the reader. Malicious instructions can still appear inside it.

[Plugins](docs/plugin-protocol.md) run as local executables with inherited
environment access. Check their origin and code before collecting sessions.

## Deletion lock

`tracevault gc --dry-run` reports candidates, including blockers. Deletion
is locked even after verification and replication. Omitting `--dry-run` or
supplying `--execute` returns exit status 2. A dry run neither clears staging
nor removes native sessions.

## HTTP access

The daemon reads the token only from the environment, by default
`TRACEVAULTD_TOKEN`. `--auth-token-env` takes the variable name. Use a
random secret of at least **32 bytes**, without whitespace or control
characters. Keep it out of arguments, logs, images and shared shell history.

Only the health route (`GET /healthz`) is public. Protected requests need exactly one
`Authorization: Bearer <token>` header with that capitalization of `Bearer`.
[Authentication](crates/tv-daemon/src/auth.rs) uses constant-time comparisons
of both the BLAKE3 hashes and token lengths. Invalid credentials return HTTP 401.

If a request supplies `Origin`, the [router](crates/tv-daemon/src/server.rs)
requires a single HTTP or HTTPS origin with root path, no query and an
authority matching `Host` case-insensitively. A mismatch returns 403.

The **same token** authorizes writes to the CAS and access to enabled MCP
tools. Give it only to trusted clients. Keep the default loopback bind and
use a protected TLS endpoint for remote access. See [self-hosting](docs/self-hosting.md)
and [data rights](docs/privacy-and-data-rights.md) before exposing the service.
