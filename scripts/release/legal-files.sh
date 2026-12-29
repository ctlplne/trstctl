#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Write the legal files of one package (license texts, third-party notices and
# where the source is) from the programs it holds, then check them against the
# same programs.
#
# Usage: scripts/release/legal-files.sh <version> <outdir> [--console] [--client] <program>...
#        scripts/release/legal-files.sh <version> <outdir> [--client] --source-only
#
# --client        the package comes from clients/ and gets that tree's terms
# --source-only   the package holds files of this repository and no program
set -euo pipefail

usage="usage: legal-files.sh <version> <outdir> [--console] [--client] (<program>...|--source-only)"
version="${1:?$usage}"
out="${2:?$usage}"
shift 2
flags=()
while :; do
	case "${1:-}" in
		--console) flags+=(-console) ;;
		--client) flags+=(-client) ;;
		--source-only) flags+=(-source-only) ;;
		*) break ;;
	esac
	shift
done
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
		-version "$version" -commit "$commit" ${flags[@]+"${flags[@]}"} ${binaries[@]+"${binaries[@]}"} "$@")
}
notices -out "$out"
notices -check "$out"
