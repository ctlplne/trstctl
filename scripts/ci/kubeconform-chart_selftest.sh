#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Proves that kubeconform-chart.sh tries a failed schema download again and
# nothing else: an invalid manifest, also beside a failed download, and an empty
# rendering fail at once.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/bin"

cat >"$scratch/bin/kubeconform" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
grep -q '^kind: Service$'
count=$(($(cat "$TEST_STATE" 2>/dev/null || echo 0) + 1))
printf '%s' "$count" >"$TEST_STATE"
if [ "$count" -gt "$TEST_FAILURES" ]; then
  echo 'Summary: 1 resource found parsing stdin - Valid: 1, Invalid: 0, Errors: 0, Skipped: 0'
  exit 0
fi
case "$TEST_KIND" in
  download | both) echo 'stdin - Service a failed validation: failed downloading schema at https://schemas.example/service.json: EOF' ;;
esac
case "$TEST_KIND" in
  invalid | both) echo 'stdin - Service b is invalid: problem validating schema: additionalProperties "prot" not allowed' ;;
esac
echo 'Summary: 1 resource found parsing stdin - Valid: 0, Invalid: 0, Errors: 1, Skipped: 0'
exit 1
SH
chmod 700 "$scratch/bin/kubeconform"

export PATH="$scratch/bin:$PATH" RUNNER_TEMP="$scratch" TEST_STATE="$scratch/runs"
export TRSTCTL_SCHEMA_ATTEMPTS=3 TRSTCTL_SCHEMA_RETRY_DELAY=0

# expect KIND FAILURES EXIT RUNS
expect() {
  rm -f "$TEST_STATE"
  local status=0
  printf 'kind: Service\n' | TEST_KIND="$1" TEST_FAILURES="$2" "$root/scripts/ci/kubeconform-chart.sh" >"$scratch/out" 2>&1 || status=$?
  if [ "$status" != "$3" ] || [ "$(cat "$TEST_STATE")" != "$4" ]; then
    echo "kubeconform-chart selftest: $1 with $2 failures ended with $status after $(cat "$TEST_STATE") runs, want $3 after $4" >&2
    cat "$scratch/out" >&2
    exit 1
  fi
}
expect download 1 0 2
expect download 9 1 3
expect invalid 1 1 1
expect both 1 1 1

status=0
"$root/scripts/ci/kubeconform-chart.sh" </dev/null >"$scratch/out" 2>&1 || status=$?
if [ "$status" = 0 ] || ! grep -q 'did not render' "$scratch/out"; then
  echo "kubeconform-chart selftest: an empty rendering passed" >&2
  exit 1
fi

echo 'ok: only a failed schema download is tried again; an empty rendering fails'
