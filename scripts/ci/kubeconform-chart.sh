#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# kubeconform-chart.sh < MANIFESTS — check rendered manifests against the
# Kubernetes API schemas.
#
# The schemas come from the internet. When the only complaints are downloads
# that failed, the check runs again, up to TRSTCTL_SCHEMA_ATTEMPTS times
# (default 4), waiting TRSTCTL_SCHEMA_RETRY_DELAY seconds (default 15) times the
# attempt number between runs. A manifest that is wrong ends the check at once
# with kubeconform's exit status. Schemas that arrived are kept, so the later
# checks of a job do not ask for them again.
#
# Nothing on standard input is a failure: in a pipe behind "helm template" it
# means that the chart did not render, which kubeconform alone calls valid.
set -euo pipefail

attempts="${TRSTCTL_SCHEMA_ATTEMPTS:-4}"
delay="${TRSTCTL_SCHEMA_RETRY_DELAY:-15}"
case "${attempts}${delay}" in
  *[!0-9]*)
    echo "kubeconform-chart: TRSTCTL_SCHEMA_ATTEMPTS and TRSTCTL_SCHEMA_RETRY_DELAY must be whole numbers" >&2
    exit 2
    ;;
esac

cache="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/kubeconform-schemas"
mkdir -p "$cache"
manifests="$(mktemp)"
answer="$(mktemp)"
trap 'rm -f "$manifests" "$answer"' EXIT
cat >"$manifests"
if ! grep -q '^kind:' "$manifests"; then
  echo "kubeconform-chart: there is no manifest to check; the chart did not render" >&2
  exit 1
fi

attempt=1
while :; do
  status=0
  kubeconform -strict -summary -ignore-missing-schemas -cache "$cache" <"$manifests" >"$answer" 2>&1 || status=$?
  cat "$answer"
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if ! grep -q 'failed downloading schema' "$answer" || grep -vE 'failed downloading schema|^Summary:|^$' "$answer" | grep -q .; then
    exit "$status"
  fi
  if [ "$attempt" -ge "$attempts" ]; then
    echo "kubeconform-chart: a schema could not be downloaded in ${attempt} attempts" >&2
    exit "$status"
  fi
  wait_s=$((delay * attempt))
  echo "::warning::a Kubernetes schema could not be downloaded on attempt ${attempt} of ${attempts}; trying again in ${wait_s}s" >&2
  sleep "$wait_s"
  attempt=$((attempt + 1))
done
