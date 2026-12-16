#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# Rebuild a local demo and preserve the installation named by its database.
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project="${COMPOSE_PROJECT_NAME:-trstctl-demo}"
image="${TRSTCTL_DEMO_CONTROL_IMAGE:-ctlplne-demo-control:local}"
set -- docker compose -p "$project" -f "$here/docker-compose.yml"
TRSTCTL_DEMO_INSTALL_ID=""
export TRSTCTL_DEMO_INSTALL_ID
TRSTCTL_DEMO_INSTALL_ID="$(sh "$here/resume-id.sh" "$project" "$image" "$@")" || exit 1
"$@" up -d --build
