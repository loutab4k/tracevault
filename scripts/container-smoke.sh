#!/usr/bin/env bash
set -euo pipefail

umask 0077

IMAGE="${1:-tracevaultd:ci}"
RUN_ID="$$-$(date +%s)"
VOLUME="tracevaultd-smoke-vol-${RUN_ID}"
CONTAINER_A="tracevaultd-smoke-a-${RUN_ID}"
CONTAINER_B="tracevaultd-smoke-b-${RUN_ID}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tracevaultd-smoke.XXXXXX")"
ACTIVE_CONTAINER=""
INFLIGHT_PID=""

cleanup() {
  local rc=$?
  if [[ -n "$INFLIGHT_PID" ]]; then
    kill "$INFLIGHT_PID" 2>/dev/null || true
    wait "$INFLIGHT_PID" 2>/dev/null || true
  fi
  if [[ $rc -ne 0 && -n "$ACTIVE_CONTAINER" ]]; then
    echo "=== tracevaultd container logs (${ACTIVE_CONTAINER}) ===" >&2
    docker logs "$ACTIVE_CONTAINER" >&2 || true
  fi
  docker rm -f "$CONTAINER_A" "$CONTAINER_B" >/dev/null 2>&1 || true
  docker volume rm -f "$VOLUME" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

# Generate a high-entropy 32-byte (64-hex) bearer token without ever printing it.
TRACEVAULTD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export TRACEVAULTD_TOKEN

AUTH_CFG="${TMP_DIR}/curl-auth.cfg"
printf 'header = "Authorization: Bearer %s"\n' "$TRACEVAULTD_TOKEN" >"$AUTH_CFG"
chmod 600 "$AUTH_CFG"

CURL_LIMITS=(--connect-timeout 5 --max-time 15)

META_FILE="${TMP_DIR}/meta.json"
cat >"$META_FILE" <<'JSON'
{
  "format_version": "0.2",
  "hash_algorithm": "blake3",
  "raw_recipient": "age1smoketestrawrecipient0000000000000000000000000000000000000",
  "sanitized_recipient": "age1smoketestsanitizedrecipient000000000000000000000000000000"
}
JSON

OBJ1_DIGEST="1111111111111111111111111111111111111111111111111111111111111111"
OBJ2_DIGEST="2222222222222222222222222222222222222222222222222222222222222222"
OBJ3_DIGEST="3333333333333333333333333333333333333333333333333333333333333333"
CASE_ID="smoke_case_01"

python3 - "$TMP_DIR" <<'PY'
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
header = b"age-encryption.org/v1\n"
(tmp / "obj1.age").write_bytes(header + b"smoke-object-one-" * 4096)
(tmp / "obj2.age").write_bytes(header + b"smoke-inflight-two-" * (100 * 1024))
(tmp / "obj3.age").write_bytes(header + b"smoke-post-restart-three-" * 2048)
(tmp / "ref1.age").write_bytes(header + b"smoke-ref-payload-v1\n" * 64)
PY

start_daemon() {
  local name="$1"
  ACTIVE_CONTAINER="$name"
  docker run -d \
    --name "$name" \
    --user 10001:10001 \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /tmp:mode=0700,noexec,nosuid,uid=10001,gid=10001 \
    -p 127.0.0.1::8787 \
    -v "${VOLUME}:/var/lib/tracevault" \
    -e TRACEVAULTD_TOKEN \
    "$IMAGE" \
    --bind 0.0.0.0:8787 \
    --vault-home /var/lib/tracevault \
    --auth-token-env TRACEVAULTD_TOKEN >/dev/null
}

host_port_of() {
  local name="$1"
  local mapped=""
  local port=""
  IFS= read -r mapped < <(docker port "$name" 8787/tcp)
  port="${mapped##*:}"
  if [[ ! "$port" =~ ^[0-9]+$ ]]; then
    echo "failed to resolve mapped host port for ${name}: ${mapped}" >&2
    return 1
  fi
  printf '%s\n' "$port"
}

wait_healthy() {
  local name="$1"
  local port="$2"
  local body=""
  for _ in $(seq 1 40); do
    if docker exec "$name" /usr/local/bin/tracevaultd healthcheck >/dev/null 2>&1 \
      && body="$(curl -fsS --connect-timeout 2 --max-time 5 "http://127.0.0.1:${port}/healthz" 2>/dev/null)"; then
      python3 - "$body" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
if data.get("ok") is not True or data.get("draining") is not False or data.get("raw_custody") is not False:
    raise SystemExit(f"unexpected /healthz payload: {data}")
PY
      return 0
    fi
    sleep 0.25
  done
  echo "tracevaultd container ${name} did not become healthy within 10s" >&2
  return 1
}

expect_status() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "${label}: expected HTTP ${expected}, got ${actual}" >&2
    return 1
  fi
}

stop_with_sigterm() {
  local name="$1"
  docker stop --signal=TERM --time 15 "$name" >/dev/null
  local code
  code="$(docker inspect -f '{{.State.ExitCode}}' "$name")"
  if [[ "$code" != "0" ]]; then
    echo "container ${name} exited with code ${code} on SIGTERM (expected 0)" >&2
    return 1
  fi
}

docker volume create "$VOLUME" >/dev/null

# Phase 1: Hardened startup, non-root check, health, and auth enforcement.
start_daemon "$CONTAINER_A"
PORT_A="$(host_port_of "$CONTAINER_A")"
wait_healthy "$CONTAINER_A" "$PORT_A"

uid="$(docker exec "$CONTAINER_A" id -u)"
gid="$(docker exec "$CONTAINER_A" id -g)"
if [[ "$uid" != "10001" || "$gid" != "10001" ]]; then
  echo "expected non-root uid:gid 10001:10001, got ${uid}:${gid}" >&2
  exit 1
fi

unauth_status="$(curl -sS "${CURL_LIMITS[@]}" -o /dev/null -w '%{http_code}' \
  "http://127.0.0.1:${PORT_A}/v1/vault/meta")"
expect_status "401" "$unauth_status" "unauthenticated GET /v1/vault/meta"

# Phase 2: Write metadata, object, and ref; verify persistence and volume permissions.
status="$(curl -sS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -X PUT --data-binary "@${META_FILE}" \
  -H 'Content-Type: application/json' \
  -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT_A}/v1/vault/meta")"
expect_status "204" "$status" "PUT /v1/vault/meta"

status="$(curl -sS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -X PUT --data-binary "@${TMP_DIR}/obj1.age" \
  -H 'Content-Type: application/octet-stream' \
  -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT_A}/v1/objects/sanitized/${OBJ1_DIGEST}")"
expect_status "204" "$status" "PUT obj1"

status="$(curl -sS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -X PUT --data-binary "@${TMP_DIR}/ref1.age" \
  -H 'Content-Type: application/octet-stream' \
  -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT_A}/v1/refs/${CASE_ID}/1")"
expect_status "204" "$status" "PUT ref1"

curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/obj1-before.age" \
  "http://127.0.0.1:${PORT_A}/v1/objects/sanitized/${OBJ1_DIGEST}"
cmp -s "${TMP_DIR}/obj1.age" "${TMP_DIR}/obj1-before.age"

meta_stat="$(docker exec "$CONTAINER_A" stat -c '%u:%g %a' /var/lib/tracevault/vault/vault.meta.json)"
if [[ "$meta_stat" != "10001:10001 600" ]]; then
  echo "unexpected vault.meta.json ownership/mode: ${meta_stat}" >&2
  exit 1
fi
vault_stat="$(docker exec "$CONTAINER_A" stat -c '%u:%g %a' /var/lib/tracevault/vault)"
if [[ "$vault_stat" != "10001:10001 700" ]]; then
  echo "unexpected vault dir ownership/mode: ${vault_stat}" >&2
  exit 1
fi

# Phase 3: Active in-flight write interrupted by SIGTERM.
curl -sS --connect-timeout 5 --max-time 20 -K "$AUTH_CFG" -X PUT \
  --limit-rate 512k -H 'Expect:' --data-binary "@${TMP_DIR}/obj2.age" \
  -H 'Content-Type: application/octet-stream' \
  -o /dev/null -w '%{http_code}' \
  "http://127.0.0.1:${PORT_A}/v1/objects/sanitized/${OBJ2_DIGEST}" \
  >"${TMP_DIR}/inflight.status" 2>"${TMP_DIR}/inflight.err" &
INFLIGHT_PID="$!"
sleep 0.3

stop_with_sigterm "$CONTAINER_A"
wait "$INFLIGHT_PID" || true
INFLIGHT_PID=""
inflight_status="$(tr -d '\r\n' <"${TMP_DIR}/inflight.status" 2>/dev/null || true)"
docker rm -f "$CONTAINER_A" >/dev/null

# Phase 4: Restart on the same persistent volume and verify recovery and integrity.
start_daemon "$CONTAINER_B"
PORT_B="$(host_port_of "$CONTAINER_B")"
wait_healthy "$CONTAINER_B" "$PORT_B"

meta_after="$(curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" "http://127.0.0.1:${PORT_B}/v1/vault/meta")"
python3 - "$META_FILE" "$meta_after" <<'PY'
import json, sys
expected = json.loads(open(sys.argv[1], encoding="utf-8").read())
actual = json.loads(sys.argv[2])
if actual != expected:
    raise SystemExit(f"vault metadata mismatch after restart: {actual} != {expected}")
PY

curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/obj1-after.age" \
  "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ1_DIGEST}"
cmp -s "${TMP_DIR}/obj1.age" "${TMP_DIR}/obj1-after.age"

curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/ref1-after.age" \
  "http://127.0.0.1:${PORT_B}/v1/refs/${CASE_ID}/1"
cmp -s "${TMP_DIR}/ref1.age" "${TMP_DIR}/ref1-after.age"

refs_json="$(curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" "http://127.0.0.1:${PORT_B}/v1/refs")"
python3 - "$refs_json" "$CASE_ID" <<'PY'
import json, sys
refs = json.loads(sys.argv[1])
case_id = sys.argv[2]
if not any(r.get("case_id") == case_id and r.get("revision") == 1 for r in refs):
    raise SystemExit(f"expected ref {case_id}/1 missing after restart: {refs}")
PY

# Correlate the in-flight upload outcome with persisted CAS state after restart.
obj2_head="$(curl -sS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -I -o /dev/null -w '%{http_code}' \
  "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ2_DIGEST}")"
case "$inflight_status" in
  204)
    expect_status "200" "$obj2_head" "acknowledged in-flight obj2 must survive restart"
    curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/obj2-after.age" \
      "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ2_DIGEST}"
    cmp -s "${TMP_DIR}/obj2.age" "${TMP_DIR}/obj2-after.age"
    ;;
  ""|000|503)
    if [[ "$obj2_head" == "200" ]]; then
      curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/obj2-after.age" \
        "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ2_DIGEST}"
      cmp -s "${TMP_DIR}/obj2.age" "${TMP_DIR}/obj2-after.age"
    elif [[ "$obj2_head" != "404" ]]; then
      echo "unexpected status for interrupted in-flight object: HTTP ${obj2_head}" >&2
      exit 1
    fi
    ;;
  *)
    echo "unexpected in-flight PUT status: HTTP ${inflight_status}" >&2
    cat "${TMP_DIR}/inflight.err" >&2 || true
    exit 1
    ;;
esac

leftover_tmp="$(docker exec "$CONTAINER_B" find /var/lib/tracevault/vault/.tmp -mindepth 1)"
if [[ -n "$leftover_tmp" ]]; then
  echo "unexpected leftover temp files after SIGTERM recovery: ${leftover_tmp}" >&2
  exit 1
fi

# Verify fresh post-restart write succeeds cleanly.
status="$(curl -sS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -X PUT --data-binary "@${TMP_DIR}/obj3.age" \
  -H 'Content-Type: application/octet-stream' \
  -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ3_DIGEST}")"
expect_status "204" "$status" "post-restart PUT obj3"

curl -fsS "${CURL_LIMITS[@]}" -K "$AUTH_CFG" -o "${TMP_DIR}/obj3-after.age" \
  "http://127.0.0.1:${PORT_B}/v1/objects/sanitized/${OBJ3_DIGEST}"
cmp -s "${TMP_DIR}/obj3.age" "${TMP_DIR}/obj3-after.age"

stop_with_sigterm "$CONTAINER_B"
echo "Container smoke test OK (non-root 10001:10001, persistence, SIGTERM exit 0, inflight=${inflight_status:-closed}, restart recovery)"
