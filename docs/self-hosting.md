# Self-hosting `tracevaultd`

Deploy `tracevaultd` on a Linux server or NAS as an encrypted ciphertext receiver on loopback, then optionally add secondary replication or read-only HTTP MCP. Read this guide when setting up a persistent host, terminating TLS, or rotating daemon credentials. Run the Linux examples from a clean checkout in Bash with shell tracing off.

> [!WARNING]
> **Keep raw keys and workstation state off the server, and protect the bearer token:**
>
> - **Never copy or mount `raw.agekey` on the server.** Keep it on the ingest workstation and in offline recovery storage. Never share the workstation's home directory, `keys/` directory, or plaintext staging area with a server, container, or build context—use a dedicated server data directory and a trusted local builder.
> - **Treat the server store as sensitive.** The receiver stores both `raw` and `sanitized` ciphertext; a sanitized key unlocks manifests and sanitized content, so protect the index, cache, and backups accordingly.
> - **One bearer token authorizes all protected routes**, including CAS writes under `/v1/*`. Only the MCP tools served at `/mcp` are read-only. Keep the token away from untrusted agents and restrict access to the host, Docker socket, and reverse proxy.

## Deployment modes

Start with a keyless receiver on loopback. Add `sanitized.agekey` only when you need [replication](#replicate-a-revision) or [read-only MCP](#enable-read-only-mcp); the two optional modes can be enabled independently or together.

| Mode | Required files on server | Active routes | `/healthz` flags |
| --- | --- | --- | --- |
| **Keyless CAS receiver** (default) | Primary CAS store (`vault/`) and token env file (`tracevaultd.env`) | `GET /healthz`; authenticated `/v1/vault/meta`, `/v1/objects/{domain}/{digest}`, `/v1/refs`, `/v1/refs/{case_id}/{revision}`, `/v1/proofs/{case_id}/{revision}` | `"ok": true`, `"raw_custody": false`, `"secondary_configured": false`, `"mcp_enabled": false` |
| **+ Replication** ([setup](#replicate-a-revision)) | Above + `keys/sanitized.agekey` (`0600`) + distinct secondary directory (`0700`); no index needed | Above + `POST /v1/replicate/{case_id}/{revision}` | `"secondary_configured": true` |
| **+ Read-only HTTP MCP** ([setup](#enable-read-only-mcp)) | Above + `keys/sanitized.agekey` (`0600`) + `index.sqlite` snapshot (`0600`) | Above + Streamable HTTP at `/mcp` | `"mcp_enabled": true` |

## Create the token

Generate 32 random bytes as 64 hex characters on the server. `tracevaultd` requires at least 32 bytes, rejects whitespace and control characters, and reads the variable name passed to `--auth-token-env`. Keep the file root-owned, mode `0600`, and outside the checkout; `set -C` refuses to overwrite an existing file.

```bash
sudo install -d -o root -g root -m 0700 /etc/tracevault
sudo sh -ec '
  umask 077
  set -C
  token=$(openssl rand -hex 32)
  printf "TRACEVAULTD_TOKEN=%s\n" "$token" > /etc/tracevault/tracevaultd.env
'
```

Choose **one** deployment below. Both bind only `127.0.0.1:8787` on the host.

## Option A — systemd

### 1. Install `tracevaultd`

Choose either a verified GitHub release binary or a source build.

**Prebuilt release (Linux x86-64):**

1. Download only `tracevaultd-<tag>-x86_64-unknown-linux-gnu.tar.gz` and `SHA256SUMS.txt` from the trusted GitHub release into an empty directory.
2. Verify the archive checksum and require `OK` for that exact archive before extracting:
   ```bash
   sha256sum --check --ignore-missing SHA256SUMS.txt
   ```
3. Extract and install the binary from that directory, then use the matching tag's [systemd unit](../deploy/tracevaultd.service):
   ```bash
   sudo install -o root -g root -m 0755 tracevaultd /usr/local/bin/tracevaultd
   ```

**Build from source (Linux):**

Requires Rust 1.95 or newer, a C toolchain, CMake, and binutils.

> [!IMPORTANT]
> Build the daemon alone. Building the CLI in the same Cargo invocation can enable `tv-vault/raw-custody` through [feature unification](https://doc.rust-lang.org/cargo/reference/resolver.html#features). Use separate invocations even on a workstation building both binaries.

```bash
(
  set -eo pipefail
  cargo tree -p tv-daemon -e features --locked -f '{p} {f}' |
    awk '/raw-custody/ { exit 1 } END { if (!NR) exit 1 }'
  cargo build --release --locked -p tv-daemon --bin tracevaultd
  check_daemon() {
    LC_ALL=C awk '/AgeRawKeyRing|RawKeyRing|raw\.agekey/ { exit 1 } END { if (!NR) exit 1 }'
  }
  nm -C target/release/tracevaultd | check_daemon
  strings target/release/tracevaultd | check_daemon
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

### 3. Start the unit

Return to the checkout. The unit passes `--vault-home /var/lib/tracevault`, placing the CAS under `vault/`. Pass `--vault-dir` if you want to override only the CAS path, and give any external store its own `ReadWritePaths=` entry and mount dependency.

```bash
sudo install -m 0644 deploy/tracevaultd.service /etc/systemd/system/tracevaultd.service
sudo systemd-analyze verify /etc/systemd/system/tracevaultd.service
sudo systemctl daemon-reload
sudo systemctl enable --now tracevaultd.service
sudo systemctl is-active tracevaultd.service
```

## Option B — Docker Compose

Requires Docker Engine 28 or newer for [loopback port publishing](https://docs.docker.com/engine/network/port-publishing/) and a recent Docker Compose with BuildKit.

- The [Dockerfile](../deploy/Dockerfile) builds only `tracevaultd`, verifies its dependency tree, symbols, and strings, and uses an entrypoint that sets `umask 0077` before replacing itself with the daemon.
- The container runs with a read-only root filesystem and listens on `0.0.0.0:8787` internally. Keep other containers off its network and preserve the `127.0.0.1:8787` loopback port mapping in [Compose](../deploy/docker-compose.yml).

```bash
vault_compose() {
  sudo env -u TRACEVAULTD_TOKEN docker compose -p tracevault \
    --env-file /etc/tracevault/tracevaultd.env -f deploy/docker-compose.yml "$@"
}
vault_compose config --quiet
vault_compose up --build --detach --wait
```

> [!NOTE]
> - Keep the same shell for subsequent `vault_compose` commands. Always run `config --quiet`—plain `config` prints the resolved bearer token.
> - Named volumes back `/var/lib/tracevault` and `/var/lib/tracevault-secondary`; the second volume stays idle until replication is configured.
> - If you use host bind mounts instead of named volumes, create fresh dedicated directories owned by UID and GID `10001` with mode `0700`. Never mount an existing client archive.

## Check the receiver

Run all three loopback checks against the running daemon:

```bash
curl -q --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8787/healthz
curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}\n' \
  http://127.0.0.1:8787/v1/refs
sudo sed -n 's/^TRACEVAULTD_TOKEN=/Authorization: Bearer /p' /etc/tracevault/tracevaultd.env |
  curl -q --noproxy '*' -fsS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs
```

Expected results on a fresh keyless receiver:

1. `GET /healthz` returns JSON with `"ok": true`, `"raw_custody": false`, `"mcp_enabled": false`, and `"secondary_configured": false`.
2. Unauthenticated `GET /v1/refs` returns `401`.
3. Authenticated `GET /v1/refs` (with a single Bearer header) returns `200`.

> [!NOTE]
> `raw_custody` is a static constant in the [router](../crates/tv-daemon/src/server.rs); it does not scan the filesystem or binary at runtime.

The authenticated [HTTP routes](architecture.md#server-interfaces) under `/v1/*` accept encrypted objects, references, vault metadata, and proofs. The daemon neither ingests local sessions nor builds a search index from uploads.

| Route group | Maximum request body |
| --- | --- |
| `/v1/objects/{domain}/{digest}`, `/v1/refs/{case_id}/{revision}`, `/v1/proofs/{case_id}/{revision}` | 256 MiB |
| `/v1/vault/meta` | 1 MiB |
| `/mcp` | 4 MiB |

### Populate a receiver

`tracevault upload-and-verify` writes to the workstation's filesystem vault. For HTTP transfer, use a trusted client over TLS or a private tunnel and send one vault's data in this order, including the bearer header on every request:

1. **`PUT /v1/vault/meta`** — Upload `vault.meta.json`. Verify the recipients match the trusted workstation before uploading objects.
2. **`PUT /v1/objects/{domain}/{digest}`** — Upload each encrypted object using `raw` or `sanitized` as `{domain}` and the filename without `.zst.age` as `{digest}`. Read each object back with `GET` and compare the ciphertext.
3. **`PUT /v1/refs/{case_id}/{revision}`** — Upload the encrypted reference last. Read its bytes back with `GET` and confirm the revision appears in `GET /v1/refs`. A successful `PUT` returns `204`.

## Enable read-only MCP

### 1. Snapshot `index.sqlite` on the workstation

A live SQLite database may still hold uncommitted changes in its write-ahead log. On the trusted workstation, set `TRACEVAULT_HOME` to the absolute vault home and create a consistent [SQLite backup](https://www.sqlite.org/cli.html#special_commands_to_sqlite3_dot_commands_) in an empty private staging directory outside it:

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

Expect `delete` and `ok` (this changes only the snapshot's journal mode). Refresh the snapshot whenever classifications or indexed cases change, and stop serving a stale snapshot before tightening access.

### 2. Install `sanitized.agekey` and `index.sqlite`

> [!WARNING]
> Transfer **only `sanitized.agekey`** from the workstation's keys over a secure channel—never `raw.agekey`. Install both files as regular files with mode `0600` inside `0700` parent directories while `tracevaultd` is stopped.

**systemd:** Stop the unit with `sudo systemctl stop tracevaultd`, install the files as `tracevault:tracevault` from a protected staging directory on the server (skip the last line for replication alone), and start with `sudo systemctl start tracevaultd`:

```bash
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault/keys
sudo install -o tracevault -g tracevault -m 0600 sanitized.agekey /var/lib/tracevault/keys/
sudo install -o tracevault -g tracevault -m 0600 index.sqlite /var/lib/tracevault/
```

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

Recreate the container after changes and pass `-f /etc/tracevault/compose.yml` on every subsequent `vault_compose` command:

```bash
vault_compose -f /etc/tracevault/compose.yml up --detach --force-recreate --wait
```

### 3. Verify startup

`tracevaultd` checks both the key and index at startup. Confirm `"mcp_enabled": true` on `GET /healthz`, then connect clients using Streamable HTTP at `/mcp`. Authenticated requests to `/mcp` return `503` when the gateway is disabled; a malformed key or unreadable index can prevent startup.

## Replicate a revision

Replication copies and verifies a revision from the primary CAS to a distinct secondary directory, ideally on another device or NAS.

- Use mode `0700` and the same owner as the primary store. Never nest either store inside the other or alias the same storage through two mounts.
- Replication requires the matching `sanitized.agekey` on the server to decrypt the manifest (even when MCP is disabled). **No `index.sqlite` is needed.**
- `--secondary-backend-id` defaults to `secondary` and cannot be blank or `primary`.

**systemd:** Create the secondary directory on the server first, add a drop-in with `sudo systemctl edit tracevaultd`, and restart the service:

```bash
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault-secondary
```

```ini
[Unit]
RequiresMountsFor=/var/lib/tracevault-secondary

[Service]
ReadWritePaths=/var/lib/tracevault-secondary
ExecStart=
ExecStart=/usr/local/bin/tracevaultd --bind 127.0.0.1:8787 --vault-home /var/lib/tracevault --auth-token-env TRACEVAULTD_TOKEN --secondary-dir /var/lib/tracevault-secondary --secondary-backend-id secondary
```

**Compose:** Add `command` under `services.tracevaultd` in `/etc/tracevault/compose.yml` and recreate the container. Named volumes on the same disk share a failure domain—mount a separate device for an independent copy:

```yaml
command:
  - --bind
  - 0.0.0.0:8787
  - --vault-home
  - /var/lib/tracevault
  - --auth-token-env
  - TRACEVAULTD_TOKEN
  - --secondary-dir
  - /var/lib/tracevault-secondary
  - --secondary-backend-id
  - secondary
```

After restarting, confirm `"secondary_configured": true` on `GET /healthz`. Replication runs only on demand via `POST /v1/replicate/{case_id}/{revision}` (replace the example with an existing encrypted revision from `GET /v1/refs`):

```bash
sudo sed -n 's/^TRACEVAULTD_TOKEN=/Authorization: Bearer /p' /etc/tracevault/tracevaultd.env |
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

Validate the configuration with `sudo nginx -t` before reloading Nginx. The MCP transport accepts loopback hosts by default; rejecting requests carrying `Origin` preserves the daemon's same-origin check. Verify over HTTPS that `GET /v1/refs` returns `401` without credentials and `200` with the bearer token.

## Rotate the token

1. Generate a replacement file using the command in [Create the token](#create-the-token), writing to `/etc/tracevault/tracevaultd.env.next`.
2. Atomically replace the active env file:
   ```bash
   sudo mv /etc/tracevault/tracevaultd.env.next /etc/tracevault/tracevaultd.env
   ```
3. Restart `tracevaultd.service` (systemd), or run Compose `up --detach --force-recreate --wait` with the same override files.
4. Update trusted clients over a secure channel, repeat the [receiver checks](#check-the-receiver), and confirm the old token now returns `401`.
