# Self-hosting tracevaultd

Run `tracevaultd` on a Linux server or NAS to receive encrypted objects.
Start with a keyless receiver on loopback. Add a sanitized key only if you
need [read-only MCP](#enable-read-only-mcp) or [replication](#replicate-a-revision).
Run the Linux examples from a clean checkout in Bash, with shell tracing off.

**Never copy or mount `raw.agekey` on the server.** Keep it on the ingest
workstation and in offline recovery storage. Never share the workstation's
home, `keys/` directory or plaintext staging area with a server, container or
build context. Use a dedicated server data directory and trusted local builder.
The receiver stores both `raw` and `sanitized` ciphertext. A sanitized key
unlocks manifests and sanitized content. Protect the index, cache and backups
as sensitive data.

One bearer token authorizes **all** protected routes, including writes.
Only the MCP tools are read-only. Keep the token away from untrusted agents
and restrict access to the host, Docker socket and proxy.

## Create the token

On the server, generate 32 random bytes as 64 hex characters. The daemon
requires at least 32 bytes and rejects whitespace and control characters.
`--auth-token-env` takes the variable name. Keep the file root-owned, mode
`0600` and outside the checkout. This command refuses to overwrite a file.

```bash
sudo install -d -o root -g root -m 0700 /etc/tracevault
sudo sh -ec '
  umask 077
  set -C
  token=$(openssl rand -hex 32)
  printf "TRACEVAULTD_TOKEN=%s\n" "$token" > /etc/tracevault/tracevaultd.env
'
```

Choose **one** of the following deployments. Both expose only
`127.0.0.1:8787` on the host.

## Option A — systemd

On Linux x86-64, download only `tracevaultd-<tag>-x86_64-unknown-linux-gnu.tar.gz`
and `SHA256SUMS.txt` from the trusted GitHub release into an empty directory.
Run `sha256sum --check --ignore-missing SHA256SUMS.txt` there and require
`OK` for that exact archive before extracting the daemon. In that directory,
run `sudo install -o root -g root -m 0755 tracevaultd /usr/local/bin/tracevaultd`.
Use the matching tag's [systemd unit](../deploy/tracevaultd.service).

For a source build on Linux, use Rust 1.95 or newer,
a C toolchain, CMake and binutils. Build the daemon alone. Building the
CLI in the same Cargo invocation can enable `tv-vault/raw-custody` through
[feature unification](https://doc.rust-lang.org/cargo/reference/resolver.html#features).
Use separate invocations even on a workstation building both binaries.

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

Create the service account once. Use a dedicated directory on local NVMe
or a mounted NAS dataset. The unit runs as `tracevault:tracevault` with
`UMask=0077` and restricts writes to its state directory and private temporary space.

```bash
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/tracevault \
  --shell /usr/sbin/nologin tracevault
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault
```

### Optional ZFS layout

Use a fresh dataset for the ciphertext store. Replace `tank` with your
existing NVMe pool. Check that the mount point is empty before mounting.
Keep `index.sqlite`, `cache/` and `keys/` outside this dataset. Objects are
already compressed with zstd and encrypted with age, so turn off ZFS
compression and access-time updates.

```bash
sudo zfs create -o mountpoint=/var/lib/tracevault/vault \
  -o recordsize=128K -o compression=off -o atime=off tank/tracevault
sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault/vault
mountpoint /var/lib/tracevault/vault
```

Ensure the dataset mounts before the service starts. For a required ZFS
mount, put `AssertPathIsMountPoint=/var/lib/tracevault/vault` in the `[Unit]`
section of a systemd drop-in to prevent writes to the underlying filesystem.

### Start the unit

Return to the checkout. The unit's `--vault-home /var/lib/tracevault` puts the CAS
under `vault/`. Use `--vault-dir` to override only that store. Give any
external store its own `ReadWritePaths=` entry and mount dependency.

```bash
sudo install -m 0644 deploy/tracevaultd.service /etc/systemd/system/tracevaultd.service
sudo systemd-analyze verify /etc/systemd/system/tracevaultd.service
sudo systemctl daemon-reload
sudo systemctl enable --now tracevaultd.service
sudo systemctl is-active tracevaultd.service
```

## Option B — Docker Compose

Use Docker Engine 28 or newer for [loopback port publishing](https://docs.docker.com/engine/network/port-publishing/)
and a recent Docker Compose with BuildKit. The [Dockerfile](../deploy/Dockerfile)
builds only the daemon and checks its dependency tree, symbols and strings.
Its entrypoint sets the umask to `0077` and replaces itself with the daemon.
The container listens on `0.0.0.0:8787` internally. Keep other containers off
its network and keep the loopback mapping in [Compose](../deploy/docker-compose.yml).

```bash
vault_compose() {
  sudo env -u TRACEVAULTD_TOKEN docker compose -p tracevault \
    --env-file /etc/tracevault/tracevaultd.env -f deploy/docker-compose.yml "$@"
}
vault_compose config --quiet
vault_compose up --build --detach --wait
```

Keep the same shell for later `vault_compose` commands. Use `config --quiet`
because ordinary `config` prints the resolved token. The read-only container
uses named volumes for `/var/lib/tracevault` and `/var/lib/tracevault-secondary`.
The second volume stays idle until you configure replication. For host bind
mounts, use fresh dedicated directories owned by UID and GID `10001` with
mode `0700`. Do not mount an existing client archive.

## Check the receiver

```bash
curl -q --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8787/healthz
curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}\n' \
  http://127.0.0.1:8787/v1/refs
sudo sed -n 's/^TRACEVAULTD_TOKEN=/Authorization: Bearer /p' /etc/tracevault/tracevaultd.env |
  curl -q --noproxy '*' -fsS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs
```

Expect `"ok": true` and `"raw_custody": false` on the public `GET /healthz`,
then `401` without credentials and `200` with a single Bearer header.
`raw_custody` is a fixed field in the [router](../crates/tv-daemon/src/server.rs).
It does not scan the filesystem or binary. On a fresh receiver
`mcp_enabled` and `secondary_configured` are both false.

The authenticated [HTTP routes](architecture.md#server-interfaces) under `/v1/*` take
encrypted objects and references, vault metadata and proofs. The body limit
is 256 MiB for objects, references and proofs, 1 MiB for `/v1/vault/meta`
and 4 MiB for `/mcp`. The daemon neither ingests local sessions nor builds
an index from uploads.

### Populate a receiver

`tracevault upload-and-verify` writes to the workstation's filesystem vault.
For HTTP transfer, use a trusted client over TLS or a private tunnel. Send
one vault's data in this order, with the bearer header on every request.

1. Send `vault.meta.json` to `PUT /v1/vault/meta`. Check the recipients
   against the trusted workstation before continuing.
2. Send each encrypted object to `PUT /v1/objects/{domain}/{digest}`. Use
   the `raw` or `sanitized` directory name and the filename without
   `.zst.age`. Read the object back with `GET` and compare the ciphertext.
3. Send the encrypted reference to `PUT /v1/refs/{case_id}/{revision}`
   last. Check its bytes with `GET` and confirm the revision appears in
   `GET /v1/refs`. A successful `PUT` returns `204`.

## Enable read-only MCP

On the trusted workstation, prepare a consistent [SQLite backup](https://www.sqlite.org/cli.html#special_commands_to_sqlite3_dot_commands_)
of the matching `index.sqlite`. A live database may still have changes in
its write-ahead log. Set `TRACEVAULT_HOME` to the absolute workstation vault
home and run this in an empty private staging directory outside it.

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

Expect `delete` and `ok`. This changes the journal mode of the snapshot only.
Refresh the snapshot whenever classifications or indexed cases change.
Stop serving a stale snapshot before tightening access.

Transfer **only `sanitized.agekey`** from the workstation's keys, using a
secure channel. Install it as a regular file, mode `0600`, at
`/var/lib/tracevault/keys/sanitized.agekey`. For MCP, also install the
snapshot at `/var/lib/tracevault/index.sqlite`, mode `0600`. Do this while
the daemon is stopped. Keep the parent directories at `0700`.

- **systemd** — Use `sudo systemctl stop tracevaultd`, install the files
  as `tracevault:tracevault` and start with `sudo systemctl start tracevaultd`.
  To install from a protected staging directory on the server, run the
  following commands there. Skip the last one for replication alone.

  ```bash
  sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault/keys
  sudo install -o tracevault -g tracevault -m 0600 sanitized.agekey /var/lib/tracevault/keys/
  sudo install -o tracevault -g tracevault -m 0600 index.sqlite /var/lib/tracevault/
  ```

- **Compose** — Put the individual files in `/etc/tracevault/` with owner
  and group `10001:10001`. Add the following override in
  `/etc/tracevault/compose.yml`. Omit the index mount for replication alone.
  The long syntax prevents an absent file becoming a directory.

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

Run `vault_compose -f /etc/tracevault/compose.yml up --detach --force-recreate --wait`
after changes and include the same override on subsequent Compose commands.
The daemon checks for the key and index at startup. Expect `"mcp_enabled": true`
and use Streamable HTTP at `/mcp`. An authenticated request returns `503`
when the gateway is disabled. A malformed key or unreadable index can
prevent startup.

## Replicate a revision

Use a distinct secondary directory, ideally on another device or NAS.
Do not nest either store inside the other or alias the same storage through
two mounts. Set mode `0700` and the same owner as the primary. Replication
requires the matching sanitized key to decrypt the manifest, even when
MCP is disabled. It needs no index.

For systemd, run `sudo install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault-secondary`
on the server first. Use
`sudo systemctl edit tracevaultd` to add this drop-in. Restart the service.

```ini
[Unit]
RequiresMountsFor=/var/lib/tracevault-secondary

[Service]
ReadWritePaths=/var/lib/tracevault-secondary
ExecStart=
ExecStart=/usr/local/bin/tracevaultd --bind 127.0.0.1:8787 --vault-home /var/lib/tracevault --auth-token-env TRACEVAULTD_TOKEN --secondary-dir /var/lib/tracevault-secondary --secondary-backend-id secondary
```

For Compose, add this `command` under `services.tracevaultd` in the override
and recreate the container. Named volumes on the same disk share a failure
domain. Mount a separate device there for an independent copy.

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

The backend ID defaults to `secondary`. It cannot be blank or `primary`.
`"secondary_configured": true` confirms that a directory was opened.
Replication runs only on `POST /v1/replicate/{case_id}/{revision}`.
Replace the example with an existing encrypted revision from `GET /v1/refs`.

```bash
sudo sed -n 's/^TRACEVAULTD_TOKEN=/Authorization: Bearer /p' /etc/tracevault/tracevaultd.env |
  curl -q --noproxy '*' -fsS --max-time 300 -H @- -X POST \
    http://127.0.0.1:8787/v1/replicate/2026-12-03_t3_c7407531/1
```

Expect `200` with `report` and `proof`. Verify the case, revision,
`secondary_backend_id` and `verified_objects`. The daemon checks the vault
metadata and reads back both domains' ciphertext and the encrypted reference.
This checks the copy. Test decryption and recovery separately on the trusted
workstation. A missing key or secondary returns `503`. Check recipient
bindings and path separation on conflicts.

## Terminate TLS at Nginx

Keep port 8787 private. For trusted non-browser clients, put Nginx on the
same host, restrict network access and replace the example name and
certificate paths. Use a valid certificate and keep access logs free of
tokens and case IDs. This example restricts health checks to local access
through the daemon's loopback port.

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

Run `sudo nginx -t` before reloading Nginx. The MCP transport accepts loopback
hosts by default. The proxy rejects requests carrying `Origin` and preserves the
daemon's same-origin check. Verify that HTTPS
`GET /v1/refs` returns `401` without credentials and `200` with the token.

## Rotate the token

Create a fresh file using the token command with `tracevaultd.env.next` as
the destination. Replace the old file with `sudo mv /etc/tracevault/tracevaultd.env.next /etc/tracevault/tracevaultd.env`.
Restart systemd's service or run Compose `up --detach --force-recreate --wait`
with the same files. Update trusted clients through a secure channel and
repeat the receiver checks. Confirm the old token now returns `401`.
