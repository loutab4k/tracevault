# syntax=docker/dockerfile:1
FROM rust:1.95-bookworm AS builder
WORKDIR /build
RUN --mount=type=tmpfs,target=/var/lib/apt/lists \
    apt-get update && apt-get install -y --no-install-recommends binutils cmake
COPY Cargo.toml Cargo.lock ./
COPY --exclude=** --exclude=!**/Cargo.toml --exclude=!**/src/**/*.rs crates/ crates/

SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
RUN <<'BUILD'
cargo tree -p tv-daemon -e features --locked -f '{p} {f}' |
    awk '/raw-custody/ { exit 1 } END { if (!NR) exit 1 }'
cargo build --release --locked -p tv-daemon --bin tracevaultd
check_daemon() {
    LC_ALL=C awk '/AgeRawKeyRing|RawKeyRing|raw\.agekey/ { exit 1 } END { if (!NR) exit 1 }'
}
nm -C target/release/tracevaultd | check_daemon
strings target/release/tracevaultd | check_daemon
BUILD

FROM debian:bookworm-slim
RUN --mount=type=tmpfs,target=/var/lib/apt/lists \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && groupadd --system --gid 10001 tracevault \
    && useradd --system --uid 10001 --gid tracevault --home-dir /var/lib/tracevault \
        --no-create-home --shell /usr/sbin/nologin tracevault \
    && install -d -o tracevault -g tracevault -m 0700 /var/lib/tracevault \
        /var/lib/tracevault/keys /var/lib/tracevault-secondary
COPY --from=builder /build/target/release/tracevaultd /usr/local/libexec/tracevaultd
COPY --chmod=0755 <<'ENTRY' /usr/local/bin/tracevaultd
#!/bin/sh
umask 0077
exec /usr/local/libexec/tracevaultd "$@"
ENTRY
USER tracevault
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["curl", "--fail", "--silent", "--show-error", "--max-time", "4", "--noproxy", "*", "http://127.0.0.1:8787/healthz"]
ENTRYPOINT ["/usr/local/bin/tracevaultd"]
CMD ["--bind", "0.0.0.0:8787", "--vault-home", "/var/lib/tracevault", "--auth-token-env", "TRACEVAULTD_TOKEN"]
