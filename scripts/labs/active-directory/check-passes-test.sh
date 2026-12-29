#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail
check="$(dirname "$0")/check-passes.sh"
proof=$(mktemp)
trap 'rm -f "$proof"' EXIT
run='=== RUN   TestCoordinator'
child='=== RUN   TestCoordinator/inverse'
passed='--- PASS: TestCoordinator (0.01s)'
inverse='    --- PASS: TestCoordinator/inverse (0.00s)'
printf '%s\n' "$run" "$child" "$passed" "$inverse" PASS > "$proof"
bash "$check" "$proof" TestCoordinator TestCoordinator/inverse
for failure in missing skipped duplicate wrong-name child-skip; do
  case "$failure" in
    missing) printf '%s\n' "$run" "$passed" ;;
    skipped) printf '%s\n' "$run" '--- SKIP: TestCoordinator (0.00s)' ;;
    duplicate) printf '%s\n' "$run" "$child" "$passed" "$inverse" "$inverse" ;;
    wrong-name) printf '%s\n' "$run" "$child" "$passed" "--- PASS: TestCoordinator/inverse2 (0.00s)" ;;
    child-skip) printf '%s\n' "$run" "$child" "$passed" "$inverse" '    --- SKIP: TestCoordinator/other (0.00s)' ;;
  esac > "$proof"
  if bash "$check" "$proof" TestCoordinator TestCoordinator/inverse >/dev/null 2>&1; then
    echo "FAIL: $failure passed"
    exit 1
  fi
done
