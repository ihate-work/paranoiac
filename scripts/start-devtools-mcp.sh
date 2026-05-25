#!/usr/bin/env bash
# Start chrome-devtools-mcp against a pinned Chrome for Testing build and an
# in-repo profile, isolated from any system Chrome.
#
# Env overrides:
#   CHROME_VERSION  Chrome for Testing version or channel (default: stable,
#                   i.e. the latest stable build, resolved at run time). Pin a
#                   full version like 149.0.7827.22 for reproducible installs.
#   CLEAN           Set to 0 to keep the existing profile instead of wiping it.
# Extra args are forwarded to chrome-devtools-mcp (e.g. --headless).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHROME_VERSION="${CHROME_VERSION:-stable}"
CACHE_DIR="$ROOT/.chrome/cache"
PROFILE_DIR="$ROOT/.chrome/profile"

mkdir -p "$CACHE_DIR"

# Install (idempotent — skips download if already cached) and grab the exe path.
EXECUTABLE="$(pnpm exec browsers install "chrome@${CHROME_VERSION}" \
  --path "$CACHE_DIR" --format '{{path}}' | tail -n1)"

if [[ ! -x "$EXECUTABLE" ]]; then
  echo "error: could not resolve Chrome executable from '$EXECUTABLE'" >&2
  exit 1
fi

# Fresh profile for a clean instance unless CLEAN=0.
if [[ "${CLEAN:-1}" != "0" ]]; then
  rm -rf "$PROFILE_DIR"
fi
mkdir -p "$PROFILE_DIR"

echo "chrome:  $EXECUTABLE" >&2
echo "profile: $PROFILE_DIR" >&2

exec pnpm exec chrome-devtools-mcp \
  --executablePath "$EXECUTABLE" \
  --userDataDir "$PROFILE_DIR" \
  "$@"
