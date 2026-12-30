#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v docker >/dev/null 2>&1 || {
  echo "docker-context-audit: docker is required" >&2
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
bash "$root/scripts/ci/docker-context-canary.sh" "$scratch/export" "$canary"

# Only a source distribution without ee/ can omit commercial witnesses.
# Filtering the commercial tree out of a mixed build must never select Core.
context="$scratch/export/context"
core=false
if [[ ! -e "$root/ee" && ! -L "$root/ee" ]]; then
  if [[ -e "$context/ee" || -L "$context/ee" ]]; then
    echo "docker-context-audit: unexpected ee/ in the Core context" >&2
    exit 1
  fi
  core=true
else
  for tree in "$root" "$context"; do
    if [[ -L "$tree/ee" || ! -f "$tree/ee/LICENSE" || ! -f "$tree/ee/web/src/index.ts" ]]; then
      echo "docker-context-audit: incomplete ee/ in source or filtered context" >&2
      exit 1
    fi
  done
fi

# The console's capability-contract build checks existence of cited tests.
# Keep precisely those test witnesses while excluding all other Go tests from
# the production build context; a new citation must update .dockerignore.
jq -r '.. | strings | select(endswith("_test.go"))' \
  "$root/internal/featureparity/feature-map-backlog.json" | sort -u >"$scratch/feature-test-evidence.txt"
while IFS= read -r evidence; do
  if [[ "$evidence" == /* || "$evidence" == *".."* ]]; then
    echo "docker-context-audit: invalid capability test path: $evidence" >&2
    exit 1
  fi
  if [[ "$core" == true && "$evidence" == ee/* ]]; then
    continue
  fi
  if [[ ! -f "$root/$evidence" || ! -f "$context/$evidence" ]]; then
    echo "docker-context-audit: capability test evidence missing from filtered context: $evidence" >&2
    exit 1
  fi
done <"$scratch/feature-test-evidence.txt"

context_kib="$(bash "$root/scripts/ci/docker-context-size.sh" "$scratch/export/context")"
max_context_kib=$((112 * 1024))
echo "docker-context-audit: PASS (uncompressed archive ${context_kib} KiB <= ${max_context_kib} KiB; planted secret excluded)"
