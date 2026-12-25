#!/usr/bin/env bash
# Run both bundled linters inside a finished CLI image, on a planted problem.
#
#   scripts/ci/check_cli_linters.sh ghcr.io/huntridge-labs/argus/cli:<tag>
#
# A scan passes when a linter is missing, so this looks for the finding itself.
set -euo pipefail

image=$1
project=$(mktemp -d "${TMPDIR:-/tmp}/cli-linters.XXXXXX")
trap 'rm -rf "$project"' EXIT
printf 'a:   1\n' > "$project/data.yaml"
printf 'import os\n' > "$project/app.py"
# The image runs as its own user, which has to be able to read these.
chmod 755 "$project"
chmod 644 "$project"/*

failed=0
check() { # linter, the text its finding must have
  local output
  output=$(docker run --rm --network none -e ARGUS_NO_UPDATE_CHECK=1 \
    -v "$project:/workspace:ro" "$image" scan "$1" --output-dir /tmp/results 2>&1) || true
  if grep -qF "$2" <<< "$output"; then
    echo "ok: $1 found the planted problem"
  else
    echo "FAIL: $1 did not find the planted problem ($2)"
    echo "$output"
    failed=1
  fi
}
check lint-yaml "too many spaces after colon"
check lint-python "'os' imported but unused"
exit "$failed"
