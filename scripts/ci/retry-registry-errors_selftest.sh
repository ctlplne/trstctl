#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

cat >"$scratch/registry-command" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
count=0
if [ -f "$TRSTCTL_RETRY_TEST_STATE" ]; then
  count="$(cat "$TRSTCTL_RETRY_TEST_STATE")"
fi
count=$((count + 1))
printf '%s' "$count" >"$TRSTCTL_RETRY_TEST_STATE"
if [ "$count" -le "$TRSTCTL_RETRY_TEST_FAILURES" ]; then
  if [ "${TRSTCTL_RETRY_TEST_KIND:-}" = "configuration" ]; then
    echo 'image configuration is invalid' >&2
  else
    echo 'docker: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/example/blobs/sha256:fixture": EOF' >&2
  fi
  exit 7
fi
echo 'image available'
SH
chmod 700 "$scratch/registry-command"

export TRSTCTL_RETRY_TEST_STATE="$scratch/attempts"
export TRSTCTL_REGISTRY_ATTEMPTS=3 TRSTCTL_REGISTRY_RETRY_DELAY=0
export TRSTCTL_RETRY_TEST_FAILURES=1 TRSTCTL_RETRY_TEST_KIND=transport
"$root/scripts/ci/retry-registry-errors.sh" "$scratch/registry-command" >"$scratch/stdout" 2>"$scratch/stderr"
test "$(cat "$TRSTCTL_RETRY_TEST_STATE")" = 2
test "$(cat "$scratch/stdout")" = 'image available'

rm "$TRSTCTL_RETRY_TEST_STATE"
export TRSTCTL_RETRY_TEST_FAILURES=3
status=0
"$root/scripts/ci/retry-registry-errors.sh" "$scratch/registry-command" >"$scratch/stdout" 2>"$scratch/stderr" || status=$?
test "$status" = 7
test "$(cat "$TRSTCTL_RETRY_TEST_STATE")" = 3

rm "$TRSTCTL_RETRY_TEST_STATE"
export TRSTCTL_RETRY_TEST_KIND=configuration
status=0
"$root/scripts/ci/retry-registry-errors.sh" "$scratch/registry-command" >"$scratch/stdout" 2>"$scratch/stderr" || status=$?
test "$status" = 7
test "$(cat "$TRSTCTL_RETRY_TEST_STATE")" = 1

echo 'ok: transient registry copy EOF retries within the bound; other failures stop immediately'
