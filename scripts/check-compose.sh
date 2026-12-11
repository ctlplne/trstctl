#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# Check the same Docker context the following Compose command will use.
set -eu

if ! command -v docker >/dev/null 2>&1; then
    echo 'Install Docker Engine or Docker Desktop from https://docs.docker.com/get-docker/ and reopen your terminal. For a standalone installation, see docs/install.md.' >&2
    exit 1
fi
if ! docker compose version >/dev/null; then
    echo 'Install or update the Docker Compose plugin from https://docs.docker.com/compose/install/ and retry docker compose version.' >&2
    exit 1
fi
if ! docker info >/dev/null; then
    echo 'Start Docker Engine or Docker Desktop. Use docker context show to check which engine this terminal uses, then retry docker info.' >&2
    exit 1
fi
