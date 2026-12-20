# Self-hosting `tracevaultd`

Deploy `tracevaultd` on a Linux server or NAS as a write-once encrypted ciphertext receiver on loopback, then optionally add secondary replication or read-only HTTP MCP. Read this guide when setting up a persistent host, terminating TLS, pushing directly from the `tracevault` CLI, or rotating daemon credentials. Run the Linux examples from a clean checkout in Bash with shell tracing off.

> [!WARNING]
> **Keep raw keys and workstation state off the server, and scope your bearer tokens:**
>
> - **Never copy or mount `raw.agekey` on the server.** Keep it on the ingest workstation and in offline recovery storage. Never share the workstation's home directory, `keys/` directory, or plaintext staging area with a server, container, or build context—use a dedicated server data directory and a trusted local builder.
> - **Treat the server store as sensitive.** The receiver stores both `raw` and `sanitized` ciphertext; a sanitized key unlocks manifests and sanitized content, so protect the index, cache, and backups accordingly.
> - **Use scoped tokens whenever you enable `/mcp`.** Pass distinct `--write-token-file` (for `/v1/*` CAS uploads and replication) and `--mcp-read-token-file` (for read-only `/mcp` tools; returns `403` on `/v1/*`). The legacy single `--auth-token-env` / `--auth-token-file` authorizes **all** protected routes, so keep it away from untrusted agents and restrict access to the host, Docker socket, and reverse proxy.

## Deployment modes

Start with a keyless receiver on loopback. Add `sanitized.agekey` only when you need [replication](#replicate-a-revision) or [read-only MCP](#enable-read-only-mcp); the two optional modes can be enabled independently or together.

| Mode | Required files on server | Active routes | `/healthz` flags |
| --- | --- | --- | --- |
| **Keyless CAS receiver** (default) | Primary CAS store (`vault/`) and write token file (`write_token`) or legacy env file | `GET /healthz`; write-authenticated `/v1/vault/meta`, `/v1/objects/{domain}/{digest}`, `/v1/refs`, `/v1/refs/{case_id}/{revision}`, `/v1/proofs/{case_id}/{revision}` | `"ok": true`, `"raw_custody": false`, `"secondary_configured": false`, `"mcp_enabled": false` |
| **+ Replication** ([setup](#replicate-a-revision)) | Above + `keys/sanitized.agekey` (`0600`) + distinct secondary directory (`0700`); no index needed | Above + write-authenticated `POST /v1/replicate/{case_id}/{revision}` | `"secondary_configured": true` |
| **+ Read-only HTTP MCP** ([setup](#enable-read-only-mcp)) | Above + `keys/sanitized.agekey` (`0600`) + `index.sqlite` snapshot (`0600`) + MCP read token (`mcp_read_token`) or legacy token | Above + MCP-authenticated Streamable HTTP at `/mcp` | `"mcp_enabled": true` |

## Create scoped tokens

Generate distinct 32-byte (64-hex) tokens on the server. `tracevaultd` requires every token to be at least **32 bytes**, rejects whitespace and control characters, enforces that `--write-token-*` and `--mcp-read-token-*` are distinct, and refuses any token file larger than `4096` bytes or accessible to group/other (`mode & 0o077 != 0`). Keep token files outside the checkout; `set -C` refuses to overwrite existing files.

**Recommended — file-based scoped tokens:**

```bash
sudo install -d -o root -g root -m 0700 /etc/tracevault
sudo sh -ec '
  umask 077
  set -C
  openssl rand -hex 32 > /etc/tracevault/write_token
  openssl rand -hex 32 > /etc/tracevault/mcp_read_token
  chmod 0400 /etc/tracevault/write_token /etc/tracevault/mcp_read_token
'
```

- For **Docker Compose**, change ownership to UID/GID `10001` (`sudo chown 10001:10001 /etc/tracevault/write_token /etc/tracevault/mcp_read_token`) because Compose bind-mounts `secrets:` files directly into the container at `/run/secrets/`.
- For **systemd**, keep the files root-owned (`0400`) and deliver them via `LoadCredential=` so systemd passes them to the unprivileged `tracevault` user under `%d/`.
- **Legacy single-token mode:** `--auth-token-env TRACEVAULTD_TOKEN` (used by the default unit and Compose file) and `--auth-token-file <path>` remain supported for single-client setups where one token covers both `/v1/*` and `/mcp`:

```bash
sudo install -d -o root -g root -m 0700 /etc/tracevault
sudo sh -ec '
  umask 077
  set -C
  printf "TRACEVAULTD_TOKEN=%s\n" "$(openssl rand -hex 32)" > /etc/tracevault/tracevaultd.env
'
```

Choose **one** deployment below. Both bind only `127.0.0.1:8787` on the host.

## Option A — systemd

### 1. Install `tracevaultd`

Choose either a verified GitHub release binary or a source build.

**Prebuilt release (Linux x86-64):**

1. Download `tracevaultd-<tag>-x86_64-unknown-linux-gnu.tar.gz` and `SHA256SUMS.txt` from the trusted GitHub release into an empty directory.
2. Verify both the GitHub build-provenance attestation and the SHA-256 checksum (requiring `OK` for that exact archive) before extracting:
   ```bash
   gh attestation verify tracevaultd-<tag>-x86_64-unknown-linux-gnu.tar.gz --repo loutab4k/tracevault
   sha256sum --check --ignore-missing SHA256SUMS.txt
   ```
3. Extract and install the binary from that directory, then use the matching tag's [systemd unit](../deploy/tracevaultd.service):
   ```bash
   sudo install -o root -g root -m 0755 tracevaultd /usr/local/bin/tracevaultd
   ```

**Build from source (Linux):**

Requires Rust 1.95 or newer, a C toolchain (`build-essential`, `pkg-config`), and `binutils` (**no CMake required** for `tracevaultd`).

> [!IMPORTANT]
> Build the daemon alone, and run `nm -C` **before** `strip`. Building the CLI in the same Cargo invocation can enable `tv-vault/raw-custody` through [feature unification](https://doc.rust-lang.org/cargo/reference/resolver.html#features), and stripping removes the symbol table needed to prove `RawKeyRing` was never linked.

```bash
(
  set -eo pipefail
  cargo tree -p tv-daemon -e features --locked -f '{p} {f}' |
    awk '/raw-custody|russh|ssh-key|services-sftp|services-s3|aws-lc/ { exit 1 } END { if (!NR) exit 1 }'
  cargo build --release --locked -p tv-daemon --bin tracevaultd
  export LC_ALL=C
  nm -C target/release/tracevaultd | awk '
    /tv_daemon|tracevaultd/ { found = 1 }
    /RawKeyRing|raw\.agekey/ { bad = 1 }
    END { exit bad || !found }
  '
  strings target/release/tracevaultd |
    awk '/RawKeyRing|raw\.agekey/ { bad = 1 } END { exit bad || !NR }'
  strip target/release/tracevaultd
  sudo install -o root -g root -m 0755 target/release/tracevaultd /usr/local/bin/tracevaultd
)
```

### 2. Create the service account

Create the dedicated `tracevault` system user and state directory once on local NVMe or a mounted NAS dataset. The unit runs as `tracevault:tracevault` with `UMask=0077` and restricts writes to its state directory and private temporary space.

```bash
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/tracevault \
  --shell /usr/sbin/nologin tracevault
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault
```

### Optional ZFS layout

Create a fresh dataset for the ciphertext store (replace `tank` with your NVMe pool) after confirming the mount point is empty. Keep `index.sqlite`, `cache/`, and `keys/` outside this dataset. Because objects are already zstd-compressed and age-encrypted, disable ZFS compression and access-time updates.

```bash
sudo zfs create -o mountpoint=/var/lib/tracevault/vault \
  -o recordsize=128K -o compression=off -o atime=off tank/tracevault
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault/vault
mountpoint /var/lib/tracevault/vault
```

> [!TIP]
> Ensure the dataset mounts before the service starts. For a required ZFS mount, add `AssertPathIsMountPoint=/var/lib/tracevault/vault` to the `[Unit]` section of a systemd drop-in so the daemon cannot write into the underlying filesystem when the dataset is unmounted.

### 3. Configure and start the unit

Return to the checkout. The shipped [systemd unit](../deploy/tracevaultd.service) passes `--vault-home /var/lib/tracevault`, placing the CAS under `vault/`. Pass `--vault-dir` if you want to override only the CAS path, and give any external store its own `ReadWritePaths=` entry and mount dependency.

Install the base unit, then add a drop-in (`sudo systemctl edit tracevaultd`) to switch from the legacy `EnvironmentFile=` default to scoped `LoadCredential=` files:

```ini
[Service]
EnvironmentFile=
LoadCredential=write_token:/etc/tracevault/write_token
LoadCredential=mcp_read_token:/etc/tracevault/mcp_read_token
ExecStart=
ExecStart=/usr/local/bin/tracevaultd --bind 127.0.0.1:8787 --vault-home /var/lib/tracevault --write-token-file %d/write_token --mcp-read-token-file %d/mcp_read_token
```

(Omit the `mcp_read_token` lines if you want a write-only receiver with `/mcp` disabled.) Then verify and enable the service:

```bash
sudo install -m 0644 deploy/tracevaultd.service /etc/systemd/system/tracevaultd.service
sudo systemd-analyze verify /etc/systemd/system/tracevaultd.service
sudo systemctl daemon-reload
sudo systemctl enable --now tracevaultd.service
sudo systemctl is-active tracevaultd.service
```

## Option B — Docker Compose

Requires Docker Engine 28 or newer for [loopback port publishing](https://docs.docker.com/engine/network/port-publishing/) and a recent Docker Compose with BuildKit.

- The [Dockerfile](../deploy/Dockerfile) builds only `tracevaultd`, verifies its dependency tree, symbols (before `strip`), and strings, and uses an entrypoint that sets `umask 0077` before replacing itself with the daemon.
- The runtime image contains **no `curl`**—its `HEALTHCHECK` runs the built-in `/usr/local/bin/tracevaultd healthcheck` probe.
- The container runs with a read-only root filesystem and listens on `0.0.0.0:8787` internally. Keep other containers off its network and preserve the `127.0.0.1:8787` loopback port mapping in [Compose](../deploy/docker-compose.yml).

For **scoped Docker secrets**, edit `deploy/docker-compose.yml` directly to remove the base `environment:` block (which enforces `${TRACEVAULTD_TOKEN:?...}` before Compose merges overrides) and uncomment the `secrets:` and `command:` blocks:

```yaml
services:
  tracevaultd:
    secrets: [write_token, mcp_read_token]
    command:
      - --bind
      - 0.0.0.0:8787
      - --vault-home
      - /var/lib/tracevault
      - --write-token-file
      - /run/secrets/write_token
      - --mcp-read-token-file
      - /run/secrets/mcp_read_token

secrets:
  write_token:
    file: /etc/tracevault/write_token
  mcp_read_token:
    file: /etc/tracevault/mcp_read_token
```

Start the stack (using the legacy env file if you did not switch to `secrets:`):

```bash
vault_compose() {
  sudo env -u TRACEVAULTD_TOKEN docker compose -p tracevault \
    --env-file /etc/tracevault/tracevaultd.env -f deploy/docker-compose.yml "$@"
}
vault_compose config --quiet
vault_compose up --build --detach --wait
```

> [!NOTE]
> - Keep the same shell for subsequent `vault_compose` commands. Always run `config --quiet`—plain `config` prints resolved environment variables.
> - Named volumes back `/var/lib/tracevault` and `/var/lib/tracevault-secondary`; the second volume stays idle until replication is configured.
> - If you use host bind mounts instead of named volumes, create fresh dedicated directories owned by UID and GID `10001` with mode `0700`. Never mount an existing client archive.

## Check the receiver

Use the built-in healthcheck (works with zero external HTTP tools) plus loopback authentication checks against the running daemon:

```bash
# Built-in probe (exits 0 only on HTTP 200 JSON with "ok": true)
tracevaultd healthcheck --url http://127.0.0.1:8787/healthz --timeout-secs 5

# Inspect capability flags and confirm unauthenticated /v1/refs returns 401
curl -q --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8787/healthz
curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}\n' \
  http://127.0.0.1:8787/v1/refs

# Write token succeeds on /v1/refs (200)
sudo awk '{print "Authorization: Bearer " $0}' /etc/tracevault/write_token |
  curl -q --noproxy '*' -fsS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs

# Scoped MCP read token is forbidden on /v1/refs (403)
sudo awk '{print "Authorization: Bearer " $0}' /etc/tracevault/mcp_read_token |
  curl -q --noproxy '*' -sS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs
```

(If you run legacy single-token mode, replace `/etc/tracevault/write_token` with `sudo sed -n 's/^TRACEVAULTD_TOKEN=/Authorization: Bearer /p' /etc/tracevault/tracevaultd.env` and skip the `403` check.)

Expected results on a fresh keyless receiver:

1. `tracevaultd healthcheck` exits `0`, and `GET /healthz` returns JSON with `"ok": true`, `"raw_custody": false`, `"mcp_enabled": false`, and `"secondary_configured": false`.
2. Unauthenticated `GET /v1/refs` returns `401`.
3. Write-token `GET /v1/refs` returns `200`.
4. Scoped MCP-read-token `GET /v1/refs` returns `403`.

> [!NOTE]
> `raw_custody` is a static constant in the [router](../crates/tv-daemon/src/server.rs); it does not scan the filesystem or binary at runtime.

The authenticated [HTTP routes](architecture.md#server-interfaces) under `/v1/*` enforce write-once CAS semantics (`409 Conflict` if an existing object or ref is uploaded with differing bytes; `204` on identical replay), require `age-encryption.org/v1\n` framing on objects and refs, and cap active requests at `32`. The daemon neither ingests local sessions nor builds a search index from uploads.

| Route group | Auth scope | Maximum request body | Notes |
| --- | --- | --- | --- |
| `/v1/objects/{domain}/{digest}`, `/v1/refs/{case_id}/{revision}` | Write (or legacy) | `256 MiB` | Requires `age-encryption.org/v1\n` framing; write-once (`409` on mismatch). |
| `/v1/proofs/{case_id}/{revision}` | Write (or legacy) | **`64 KiB`** | Must be valid JSON. |
| `/v1/vault/meta` | Write (or legacy) | `1 MiB` | Write-once recipient binding (`409` on mismatch). |
| `/mcp` | MCP read (or legacy) | `4 MiB` | Streamable HTTP MCP (`503` when disabled). |

### Populate a receiver

**Recommended — push natively from the `tracevault` CLI:**

Point `tracevault` at your TLS-terminated `tracevaultd` endpoint with `--vault-url` and `--vault-token-file` (or `--vault-token-env`), or persist the backend in `<vault_home>/config.toml`:

```toml
# <vault_home>/config.toml
backend = "http"
url = "https://vault.example.com"
token_file = "keys/write_token" # relative to <vault_home>, or absolute path
```

Then initialize, upload, verify, and (optionally) purge local staging directly from the workstation:

```bash
tracevault init \
  --vault-url https://vault.example.com \
  --vault-token-file ~/.config/tracevault/write_token

tracevault upload-and-verify <case_id> \
  --vault-url https://vault.example.com \
  --vault-token-file ~/.config/tracevault/write_token \
  --purge-staging
```

You can also use `tracevault replicate <case_id> --secondary-url https://backup.example.com --secondary-token-file ...` to push an opaque secondary copy to a remote `tracevaultd`.

**Manual HTTP transfer (custom clients or troubleshooting):**

If you upload without the CLI, use a trusted client over TLS or a private tunnel and send one vault's data in this order with the write bearer header on every request:

1. **`PUT /v1/vault/meta`** — Upload `vault.meta.json`. Verify the recipients match the trusted workstation before uploading objects.
2. **`PUT /v1/objects/{domain}/{digest}`** — Upload each age-encrypted object using `raw` or `sanitized` as `{domain}` and the filename without `.zst.age` as `{digest}`. Read each object back with `GET` and compare the ciphertext.
3. **`PUT /v1/refs/{case_id}/{revision}`** — Upload the encrypted reference last (atomic commit point). Read its bytes back with `GET` and confirm the revision appears in `GET /v1/refs`. A successful `PUT` returns `204`.
4. **`PUT /v1/proofs/{case_id}/{revision}`** — Optionally store the `<= 64 KiB` JSON verification proof.

## Enable read-only MCP

### 1. Snapshot `index.sqlite` on the workstation

A live SQLite database may still hold uncommitted changes in its write-ahead log. On the trusted workstation, set `TRACEVAULT_HOME` to the absolute vault home and create a standalone [SQLite backup](https://www.sqlite.org/cli.html#special_commands_to_sqlite3_dot_commands_) in an empty private staging directory outside it:

```bash
(
  set -e
  umask 077
  db="${TRACEVAULT_HOME:?set the workstation vault home}/index.sqlite"
  test -f "$db"
  test ! -e index.sqlite
  sqlite3 -batch -init /dev/null "$db" '.backup index.sqlite'
  sqlite3 -batch -init /dev/null index.sqlite 'PRAGMA journal_mode=DELETE; PRAGMA quick_check;'
)
```

Expect `delete` and `ok` (this changes only the snapshot's journal mode). Refresh the snapshot whenever classifications or indexed cases change, and remove or replace any stale snapshot before tightening access.

### 2. Install `sanitized.agekey` and `index.sqlite`

> [!WARNING]
> Transfer **only `sanitized.agekey`** from the workstation's keys over a secure channel—never `raw.agekey`. Install both files as regular files with mode `0600` inside `0700` parent directories.

**systemd (initial setup):** Stop the unit with `sudo systemctl stop tracevaultd`, install the files as `tracevault:tracevault` from a protected staging directory on the server (skip the last line for replication alone), and start with `sudo systemctl start tracevaultd`:

```bash
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault/keys
sudo install -o tracevault -g tracevault -m 0600 sanitized.agekey /var/lib/tracevault/keys/
sudo install -o tracevault -g tracevault -m 0600 index.sqlite /var/lib/tracevault/
```

**Hot-reloading `index.sqlite` without restart (systemd):** Once MCP is active, `tracevaultd` tracks `(device, inode, mtime)` of `index.sqlite` and automatically reloads a fresh standalone snapshot (`PRAGMA journal_mode=DELETE`) when replaced atomically by rename—with no service restart:

```bash
sudo install -o tracevault -g tracevault -m 0600 index.sqlite /var/lib/tracevault/index.sqlite.next
sudo mv /var/lib/tracevault/index.sqlite.next /var/lib/tracevault/index.sqlite
```

Make sure no non-empty `index.sqlite-wal` or `index.sqlite-journal` sidecars exist alongside `index.sqlite`; `tracevaultd` rejects them on inode replacement so stale journal frames can never overlay a new snapshot.

**Compose:** Place the individual files in `/etc/tracevault/` owned by `10001:10001` (mode `0600`) and create `/etc/tracevault/compose.yml` (omit the `index.sqlite` mount for replication alone). Long bind syntax with `create_host_path: false` prevents Docker from creating a directory if a file is missing:

```yaml
services:
  tracevaultd:
    volumes:
      - type: bind
        source: /etc/tracevault/sanitized.agekey
        target: /var/lib/tracevault/keys/sanitized.agekey
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: /etc/tracevault/index.sqlite
        target: /var/lib/tracevault/index.sqlite
        read_only: true
        bind:
          create_host_path: false
```

Recreate the container after changes (Docker single-file bind mounts pin the host inode, so replacing `/etc/tracevault/index.sqlite` by `mv` requires recreating the container unless you bind-mount a directory instead) and pass `-f /etc/tracevault/compose.yml` on every subsequent `vault_compose` command:

```bash
vault_compose -f /etc/tracevault/compose.yml up --detach --force-recreate --wait
```

### 3. Verify startup

`tracevaultd` checks the MCP credential (`--mcp-read-token-*` or legacy token), sanitized key, and index at startup. Confirm `"mcp_enabled": true` on `GET /healthz`, then connect MCP clients using Streamable HTTP at `/mcp` with the **MCP read token**. Authenticated requests to `/mcp` return `503` when the gateway is disabled; a malformed key or unreadable index prevents startup.

## Replicate a revision

Replication copies and verifies a revision from the primary CAS to a distinct secondary directory, ideally on another device or NAS.

- Use mode `0700` and the same owner as the primary store. Never nest either store inside the other or alias the same storage through two mounts.
- Replication requires the matching `sanitized.agekey` on the server to decrypt the manifest (even when MCP is disabled). **No `index.sqlite` is needed.**
- `--secondary-backend-id` defaults to `secondary` and cannot be blank or `primary`.

**systemd:** Create the secondary directory on the server first, extend your systemd drop-in (`sudo systemctl edit tracevaultd`) with `--secondary-dir` and `ReadWritePaths=`, and restart the service:

```bash
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault-secondary
```

```ini
[Unit]
RequiresMountsFor=/var/lib/tracevault-secondary

[Service]
ReadWritePaths=/var/lib/tracevault-secondary
ExecStart=
ExecStart=/usr/local/bin/tracevaultd --bind 127.0.0.1:8787 --vault-home /var/lib/tracevault --write-token-file %d/write_token --mcp-read-token-file %d/mcp_read_token --secondary-dir /var/lib/tracevault-secondary --secondary-backend-id secondary
```

**Compose:** Add `--secondary-dir` and `--secondary-backend-id` to `command:` under `services.tracevaultd` in `/etc/tracevault/compose.yml` and recreate the container. Named volumes on the same disk share a failure domain—mount a separate device for an independent copy:

```yaml
command:
  - --bind
  - 0.0.0.0:8787
  - --vault-home
  - /var/lib/tracevault
  - --write-token-file
  - /run/secrets/write_token
  - --mcp-read-token-file
  - /run/secrets/mcp_read_token
  - --secondary-dir
  - /var/lib/tracevault-secondary
  - --secondary-backend-id
  - secondary
```

After restarting, confirm `"secondary_configured": true` on `GET /healthz`. Replication runs on demand via `POST /v1/replicate/{case_id}/{revision}` using the **write token** (replace the example with an existing encrypted revision from `GET /v1/refs`):

```bash
sudo awk '{print "Authorization: Bearer " $0}' /etc/tracevault/write_token |
  curl -q --noproxy '*' -fsS --max-time 300 -H @- -X POST \
    http://127.0.0.1:8787/v1/replicate/2026-12-03_t3_c7407531/1
```

Expect `200` with `report` and `proof`, and check `case_id`, `revision`, `secondary_backend_id`, and `verified_objects`. The daemon verifies vault metadata and reads back both domains' ciphertext plus the encrypted reference. Test decryption and recovery separately on the trusted workstation. A missing key or secondary returns `503`; on conflicts, check recipient bindings and path separation.

## Terminate TLS at Nginx

Keep port `8787` bound to loopback. For trusted non-browser clients, place Nginx on the same host, restrict network access, replace `vault.example.com` and the certificate paths with valid values, and keep access logs free of tokens and case IDs. This configuration restricts `/healthz` to local loopback checks only.

```nginx
server {
    listen 443 ssl;
    server_name vault.example.com;
    ssl_certificate /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 256m;
    access_log off;

    if ($host != vault.example.com) { return 421; }
    if ($http_origin != "") { return 403; }
    location = /healthz { return 404; }
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host 127.0.0.1:8787;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Connection "";
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

Validate the configuration with `sudo nginx -t` before reloading Nginx. The MCP transport accepts loopback hosts by default; rejecting requests carrying `Origin` preserves the daemon's same-origin check. Verify over HTTPS that `GET /v1/refs` returns `401` without credentials, `403` with the MCP read token, and `200` with the write token.

## Rotate tokens

Rotate `write_token` and `mcp_read_token` independently (or rotate `tracevaultd.env` in legacy mode):

1. Generate the replacement token file with mode `0400` using the command in [Create scoped tokens](#create-scoped-tokens), writing to `/etc/tracevault/<token_file>.next` (ensure ownership is `10001:10001` for Docker secrets).
2. Atomically replace the active file:
   ```bash
   sudo mv /etc/tracevault/write_token.next /etc/tracevault/write_token
   ```
3. Restart `tracevaultd.service` (systemd), or run Compose `up --detach --force-recreate --wait` with the same override files.
4. Update trusted clients over a secure channel, repeat the [receiver checks](#check-the-receiver), and confirm the old token now returns `401`.
