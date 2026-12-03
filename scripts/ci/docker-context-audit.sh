#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v docker >/dev/null 2>&1 || {
  echo "docker-context-audit: docker is required" >&2
  exit 1
}
command -v rg >/dev/null 2>&1 || {
  echo "docker-context-audit: rg is required" >&2
  exit 1
}
command -v jq >/dev/null 2>&1 || {
  echo "docker-context-audit: jq is required to check capability evidence" >&2
  exit 1
}

scratch="$(mktemp -d "${TMPDIR:-/tmp}/trstctl-docker-context.XXXXXX")"
install -d -m 0700 "$root/.sandbox-build"
canary_dir="$(mktemp -d "$root/.sandbox-build/docker-context-audit.XXXXXX")"
canary="TRSTCTL_DOCKER_CONTEXT_SECRET_CANARY_${RANDOM}_${RANDOM}_$$"
nested_dirs=()
cleanup() {
  rm -rf "$scratch" "$canary_dir" "${nested_dirs[@]:-}"
}
trap cleanup EXIT

printf '%s\n' "$canary" >"$canary_dir/operator-secret.tmp"

# Secret-format files must be excluded at any depth, not only at the context
# root (N0074). Plant one of each below directories the build does copy.
for parent in deploy internal; do
  nested="$(mktemp -d "$root/$parent/context-audit-canary.XXXXXX")"
  nested_dirs+=("$nested")
  for name in x.key x.pem x.p12 x.pfx x.jks x.secret x.secrets x.tfstate x.tfvars id_ed25519 kubeconfig .npmrc .netrc .env; do
    printf '%s\n' "$canary" >"$nested/$name"
  done
  install -d "$nested/.claude"
  printf '%s\n' "$canary" >"$nested/.claude/settings.local.json"
done

docker build \
  --file "$root/deploy/docker/Dockerfile" \
  --target context-audit \
  --output "type=local,dest=$scratch/export" \
  "$root" >/dev/null

if [ -e "$scratch/export/context/.sandbox-build" ]; then
  echo "docker-context-audit: ignored .sandbox-build entered the filtered context" >&2
  exit 1
fi
if rg -a -q --fixed-strings "$canary" "$scratch/export"; then
  echo "docker-context-audit: planted secret canary entered a Docker stage" >&2
  exit 1
fi

# The console's capability-contract build checks existence of cited tests.
# Keep precisely those test witnesses while excluding all other Go tests from
# the production build context; a new citation must update .dockerignore.
jq -r '.. | strings | select(endswith("_test.go"))' \
  "$root/internal/featureparity/feature-map-backlog.json" | sort -u >"$scratch/feature-test-evidence.txt"
while IFS= read -r evidence; do
  if [[ "$evidence" == /* || "$evidence" == *".."* || ! -f "$scratch/export/context/$evidence" ]]; then
    echo "docker-context-audit: capability test evidence missing from filtered context: $evidence" >&2
    exit 1
  fi
done <"$scratch/feature-test-evidence.txt"

context_kib="$(bash "$root/scripts/ci/docker-context-size.sh" "$scratch/export/context")"
max_context_kib=$((96 * 1024))
echo "docker-context-audit: PASS (uncompressed archive ${context_kib} KiB <= ${max_context_kib} KiB; planted secret excluded)"
