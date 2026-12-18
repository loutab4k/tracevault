# Proposal `prop-2026-12-18-mise-tuf-tls`

```json
{
  "proposal_id": "prop-2026-12-18-mise-tuf-tls",
  "source_cases": [
    {
      "case_id": "2026-12-03_t3_10483c2e",
      "revision": 1,
      "span_ids": [
        "t3:turn-item:message:mcp%3Ab92a6e07-f8c7-4e15-bb9b-b9eb1c508ff8",
        "t3:turn-item:provider:codex:native-item:msg_0c0cc8e79780cbc9016b112fbc11cc87d28948eed1c4b3716a",
        "codex:msg_0c0cc8e79780cbc9016b112fbc11cc87d28948eed1c4b3716a"
      ]
    }
  ],
  "error_tag": "tuf_provenance_error",
  "fix_ladder_level": "test_linter_hook",
  "target_repo": "dotfiles",
  "status": "proposed"
}
```

## Problem & Root Cause

In case `2026-12-03_t3_10483c2e`, `mise upgrade --global` (invoked by `topgrade`) repeatedly failed while installing `npm:playwright@latest` with an opaque `aube install failed: npm provenance ... did not verify` error. The actual root cause was that Homebrew's macOS build of `mise 2026.12.1` shipped a TLS client capped at TLS 1.2 while `tuf-repo-cdn.sigstore.dev` requires TLS 1.3 (fixed upstream in `mise 2026.12.2`). Without an automated check, agents initially had to isolate `aube`, TUF `17.root.json` 404 handling, package-age rules, and TLS versions by hand.

## Fix Ladder Justification

- Chosen level: **1 — `test_linter_hook`** (deterministic local check script in `dotfiles`).
- Why not levels 2–5: an executable check detects the known-bad `mise` build and TLS 1.3 handshake mismatch directly on the machine without weakening npm provenance verification or adding prompt rules to `AGENTS.md` / `home`.

## Proposed Minimal Diff (`dotfiles`, not applied)

```diff
--- /dev/null
+++ b/macbook/tests/mise-provenance-tls.sh
@@ -0,0 +1,22 @@
+#!/usr/bin/env bash
+set -euo pipefail
+
+# Guard against mise 2026.12.1 macOS Homebrew build whose TLS 1.2 cap breaks Sigstore TUF provenance.
+version_line="$(mise --version 2>/dev/null || true)"
+if [[ -z "$version_line" ]]; then
+  echo "SKIP: mise not installed"
+  exit 0
+fi
+
+ver="${version_line%% *}"
+if [[ "$ver" == "2026.12.1" ]]; then
+  echo "FAIL: mise $ver on macOS cannot negotiate TLS 1.3 with Sigstore TUF; upgrade to >= 2026.12.2" >&2
+  exit 1
+fi
+
+if [[ "${MISE_TLS_LIVE_CHECK:-0}" == "1" ]]; then
+  # Exercise mise's own TLS client (not system curl) against an npm tool metadata lookup.
+  MISE_VERBOSE=1 mise ls-remote npm:playwright >/dev/null
+fi
+echo "OK: mise $ver passes provenance TLS guard"
```

## Verification Plan

- **Trigger:** Run `macbook/tests/mise-provenance-tls.sh` with a fake `PATH` stub outputting `2026.12.1 macos-arm64` -> exits non-zero (`1`) with diagnostic naming TLS 1.3 and `>= 2026.12.2`.
- **Holdout:** Replay against another npm-provenance package failure case (e.g., future `aube` / Sigstore TUF error on a non-Playwright package) to confirm the guard separates known-bad `mise` TLS builds from package-specific provenance mismatches.
- **Regression:** Run `macbook/tests/mise-provenance-tls.sh` on the real Mac with current `mise` (`>= 2026.12.2`) and offline (`MISE_TLS_LIVE_CHECK=0`) -> exits `0` in `< 100 ms` without touching network or disabling provenance checks.
