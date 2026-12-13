#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Check all live release bases together, so one moved image cannot hide another.
set -euo pipefail
cd "$(dirname "$0")/../.."
go_version="$(awk '/^toolchain / {sub(/^go/, "", $2); print $2}' go.mod)"
test -n "$go_version"
go_key="GOLANG_$(echo "$go_version" | tr '.' '_')_BOOKWORM"

rc=0
check() {
  scripts/ci/resolve-pinned-base.sh "$@" || rc=1
}
check node:22-bookworm-slim NODE_22_BOOKWORM_SLIM node
check "golang:${go_version}-bookworm" "$go_key" golang
check gcr.io/distroless/static-debian12:nonroot DISTROLESS_STATIC_DEBIAN12_NONROOT gcr.io/distroless/static-debian12
check debian:bookworm-slim DEBIAN_BOOKWORM_SLIM debian
exit "$rc"
