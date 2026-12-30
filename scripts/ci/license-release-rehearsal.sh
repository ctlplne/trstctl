#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Build the standalone archive and the control plane's Linux package the way a
# release builds them, with a license key that exists only during this run, and
# put their programs through every state of a license.
#
# Usage: scripts/ci/license-release-rehearsal.sh
# Env:   TRSTCTL_NFPM   the pinned nfpm (scripts/release/install-nfpm.sh)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"

# The rehearsal gives each database a private runtime cache. Keep the CI-seeded
# public archive as its separate source; the server still verifies its pin.
# Preserve an explicit source and leave a genuinely cold install online.
archive_source="${TMPDIR:-/tmp}/trstctl-pg-bin"
if [[ -z "${TRSTCTL_BUNDLED_PG_ARCHIVE_DIR:-}" && -d "$archive_source" && ! -L "$archive_source" ]]; then
  export TRSTCTL_BUNDLED_PG_ARCHIVE_DIR="$archive_source"
fi

go run ./cmd/trstctl-license gen-key --private-key "$work/test.key" --public-key "$work/test.pub" >/dev/null
LICENSE_KEYS_B64="$(base64 <"$work/test.pub" | tr -d '\n')"
export LICENSE_KEYS_B64
platform="$(go env GOHOSTOS)_$(go env GOHOSTARCH)"
python3 scripts/release/standalone-bundle.py v0.0.0 "$platform" "$work/archive"
TRSTCTL_PKG_ARCHES="$(go env GOHOSTARCH)" TRSTCTL_PKG_PRODUCTS=server \
	scripts/release/os-packages.sh v0.0.0 "$work/packages"
scripts/ci/license-rehearsal.py --test-key "$work/test.key" \
	--archive "$work/archive/trstctl_0.0.0_${platform}.tar.gz" \
	--package "$work/packages/trstctl_0.0.0_$(go env GOHOSTARCH).deb"

# Use the same unpublishable build and key. No test entitlement reaches
# the public installer or a release artifact.
if [[ "${TRSTCTL_FIRST_ADMIN_BROWSER:-0}" == 1 ]]; then
	python3 -I scripts/ci/first-admin-browser.py \
		--archive "$work/archive/trstctl_0.0.0_${platform}.tar.gz" --test-key "$work/test.key"
fi
