# syntax=docker/dockerfile:1
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /build
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update --error-on=any && apt-get install -y --no-install-recommends pkg-config binutils build-essential
COPY Cargo.toml Cargo.lock ./
COPY --exclude=** --exclude=!**/Cargo.toml --exclude=!**/src/**/*.rs crates/ crates/

SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
RUN <<'BUILD'
cargo tree --locked -p tv-daemon -e features -f '{p} {f}' |
    awk '/raw-custody|russh|ssh-key|services-sftp|services-s3|aws-lc/ { print; bad = 1 } END { exit bad || !NR }'
cargo build --release --locked -p tv-daemon --bin tracevaultd
export LC_ALL=C
nm -C target/release/tracevaultd | awk '
    /tv_daemon|tracevaultd/ { found = 1 }
    /RawKeyRing|raw\.agekey/ { bad = 1 }
    END { exit bad || !found }
'
strings target/release/tracevaultd | awk '/RawKeyRing|raw\.agekey/ { bad = 1 } END { exit bad || !NR }'
strip target/release/tracevaultd
BUILD

FROM debian:bookworm-slim
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update --error-on=any && apt-get install -y --no-install-recommends ca-certificates \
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
USER 10001:10001
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/tracevaultd", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/tracevaultd"]
CMD ["--bind", "0.0.0.0:8787", "--vault-home", "/var/lib/tracevault", "--auth-token-env", "TRACEVAULTD_TOKEN"]
