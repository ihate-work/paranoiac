#!/usr/bin/env bash
# End-to-end crypto interop test for the bash WI client against a WebCrypto (JS)
# broker/approver. Proves request HMAC + encrypt-then-MAC response interoperate.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${PORT:-8799}"
# 32-byte PSK, base64url (no padding).
PSK="$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
export PARANOIAC_PSK="$PSK" PORT
export PARANOIAC_WI_ID="wi_testworkload01"
export PARANOIAC_WORKER_URL="http://127.0.0.1:$PORT"
export PARANOIAC_POLL_INTERVAL=1

node test/mock-broker.mjs &
MOCK_PID=$!
trap 'kill "$MOCK_PID" 2>/dev/null || true' EXIT
# wait for "ready"
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$PORT/response?wiId=x&requestId=x" >/dev/null 2>&1 && break
  sleep 0.1
done

OUT="$(./paranoiac request-github-token --owner acme --repo widgets --perm contents=read --reason "ci build" 2>/dev/null)"
EXPECTED="ghs_TESTTOKEN_widgets"

if [ "$OUT" = "$EXPECTED" ]; then
  echo "PASS: WI client round-trip produced the expected token ($OUT)"
else
  echo "FAIL: expected '$EXPECTED', got '$OUT'" >&2
  exit 1
fi

# git credential helper, driven through `git credential fill` so git's own
# protocol parsing is exercised. `path` is only sent with useHttpPath=true.
HELPER="!$(pwd)/paranoiac git-credential"
FILLED="$(printf 'protocol=https\nhost=github.com\npath=acme/widgets.git\n\n' \
  | GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c "credential.helper=$HELPER" \
    -c credential.useHttpPath=true credential fill)"
if grep -qx 'username=x-access-token' <<<"$FILLED" && grep -qx 'password=ghs_TESTTOKEN_widgets' <<<"$FILLED"; then
  echo "PASS: git credential fill returned the scoped token"
else
  echo "FAIL: git credential fill output: $FILLED" >&2
  exit 1
fi

# Non-github.com hosts must produce no output so git falls through to other helpers.
NON_GH="$(printf 'protocol=https\nhost=gitlab.com\npath=acme/widgets.git\n\n' | ./paranoiac git-credential get)"
if [ -z "$NON_GH" ]; then
  echo "PASS: non-github.com host yields no credentials"
else
  echo "FAIL: non-github.com host got credentials: $NON_GH" >&2
  exit 1
fi

# A missing repo path must fail instead of requesting a token for no repo.
if printf 'protocol=https\nhost=github.com\n\n' | ./paranoiac git-credential get 2>/dev/null; then
  echo "FAIL: git-credential without a repo path should fail" >&2
  exit 1
else
  echo "PASS: git-credential without a repo path fails"
fi
