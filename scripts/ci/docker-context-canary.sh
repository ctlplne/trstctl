#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -eu

# A Docker COPY can include hidden and binary files. Search the exported bytes
# regardless of the checkout's ignore rules. grep exits 1 for an absent marker.
unset GREP_OPTIONS
if LC_ALL=C grep -raFq -e "${2:?expected a canary}" "${1:?expected an export directory}"; then
  echo "docker-context-audit: planted secret canary entered a Docker stage" >&2
  exit 1
else
  status=$?
  if [ "$status" -ne 1 ]; then
    echo "docker-context-audit: could not search the exported context" >&2
    exit "$status"
  fi
fi
