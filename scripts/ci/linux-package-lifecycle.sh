#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Exercise the Linux .deb and .rpm packages on clean distribution images, the way
# an operator installs and upgrades them: scripts/ci/linux-package-lifecycle-inner.sh
# runs in each container. The images are the official ones, pinned by digest, and
# run natively on this host's architecture (no emulation).
#
# Usage: scripts/ci/linux-package-lifecycle.sh <current-pkg-dir> <prior-fixture-dir> <current-version>
#   <current-pkg-dir>    output of scripts/release/os-packages.sh
#   <prior-fixture-dir>  output of TRSTCTL_PKG_PRIOR=1 scripts/release/os-packages.sh
#   <current-version>    the version string the current packages were built with
# Containers are started with --rm and mount the packages read-only. Nothing else
# is created on the host.
set -euo pipefail

pkgdir="${1:?usage: linux-package-lifecycle.sh <current-pkg-dir> <prior-fixture-dir> <current-version>}"
priordir="${2:?usage: linux-package-lifecycle.sh <current-pkg-dir> <prior-fixture-dir> <current-version>}"
version="${3:?usage: linux-package-lifecycle.sh <current-pkg-dir> <prior-fixture-dir> <current-version>}"
version="${version#v}"
pkgdir="$(cd "$pkgdir" && pwd)"
priordir="$(cd "$priordir" && pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
commit="$(git -C "$root" rev-parse HEAD)"

case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "unsupported host architecture $(uname -m)" >&2; exit 1 ;;
esac

# family image
# AlmaLinux ships systemd and systemd-analyze, so it also verifies the unit files;
# Fedora has neither, so it covers the no-systemd path on a second rpm toolchain.
images=(
	"deb debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75"
	"deb ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
	"rpm almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047"
	"rpm fedora@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5"
)

for spec in "${images[@]}"; do
	read -r family image <<<"$spec"
	echo "##### ${image%%@*} (${family}, linux/${arch})"
	docker run --rm --pull=missing --platform "linux/${arch}" \
		-v "${pkgdir}:/pkgs:ro" -v "${priordir}:/prior:ro" \
		-v "${root}/scripts/ci/linux-package-lifecycle-inner.sh:/lifecycle.sh:ro" \
		-e "TRSTCTL_EXPECT_COMMIT=${commit}" -e "TRSTCTL_CURRENT_VERSION=${version}" \
		"$image" bash /lifecycle.sh "$family" "$arch"
done
echo "linux-package-lifecycle: every image passed"
