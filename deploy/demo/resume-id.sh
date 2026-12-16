#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# Emit just the local demo's installation ID. A fresh project has no ID
# yet. Never substitute a new one for a failed read of retained data.
set -eu
project=$1
image=$2
shift 2
volume="$(docker volume ls -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.volume=pgdata")" || exit 1
if [ -z "$volume" ]; then exit 0; fi
"$@" up -d --wait --wait-timeout 90 postgres >&2 || exit 1
# A previous compose down can leave the database but no local image.
if ! docker image inspect --format '{{.Id}}' "$image" >/dev/null 2>&1; then
  "$@" build trstctl >&2 || exit 1
fi
id="$("$@" run --rm -T --no-deps --pull never trstctl license install-id)" || {
  printf '%s\n' 'Cannot read the saved demo installation ID. Check PostgreSQL and the local control image before rebuilding.' >&2
  exit 1
}
suffix=${id#tci-}
case "$suffix" in
  *[!0123456789abcdef]*) valid=no ;;
  *) valid=yes ;;
esac
if [ "$valid" != yes ] || [ "$id" = "$suffix" ] || [ "${#suffix}" -ne 32 ]; then
  printf '%s\n' 'Unexpected installation ID from the saved demo. Stopping before the licensed image build.' >&2
  exit 1
fi
printf '%s\n' "$id"
