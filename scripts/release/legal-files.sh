#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Write the legal files of one package (license texts, third-party notices and
# where the source is) from the programs it holds, then check them against the
# same programs.
#
# Usage: scripts/release/legal-files.sh <version> <outdir> [--console] <program>...
set -euo pipefail

version="${1:?usage: legal-files.sh <version> <outdir> [--console] <program>...}"
out="${2:?usage: legal-files.sh <version> <outdir> [--console] <program>...}"
shift 2
console=()
if [ "${1:-}" = --console ]; then
	console=(-console)
	shift
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binaries=()
for program in "$@"; do
	binaries+=(-binary "$(cd "$(dirname "$program")" && pwd)/$(basename "$program")")
done
mkdir -p "$out"
out="$(cd "$out" && pwd)"
commit="$(git -C "$root" rev-parse HEAD)"

notices() {
	(cd "$root" && env -u GOOS -u GOARCH -u CGO_ENABLED go run ./tools/notices -root . \
		-version "$version" -commit "$commit" ${console[@]+"${console[@]}"} "${binaries[@]}" "$@")
}
notices -out "$out"
notices -check "$out"
