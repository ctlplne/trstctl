#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# The release asset with the source for somebody without internet access: the
# exact commit, and the unchanged module archive of every dependency under the
# Mozilla Public License 2.0 that any trstctl module requires.
#
# Usage: scripts/release/source-archive.sh <vX.Y.Z|candidate-name> <outdir>
set -euo pipefail

version_input="${1:?usage: source-archive.sh <vX.Y.Z|candidate-name> <outdir>}"
out="${2:?usage: source-archive.sh <vX.Y.Z|candidate-name> <outdir>}"
version="${version_input#v}"
case "$version" in
	"" | *[!A-Za-z0-9._-]*) echo "invalid release version" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
prefix="trstctl_${version}_source"
mkdir -p "$work/$prefix/mpl-modules"

git -C "$root" archive --format=tar --prefix="$prefix/" HEAD | tar -xf - -C "$work"

# module_info reads where a module lies, and tries again when the network fails.
# go writes that failure into the answer and not to standard error.
module_info() {
	local try
	for try in 1 2 3 4; do
		if info="$(cd "$root" && go mod download -json "$1")"; then
			return 0
		fi
		echo "source archive: no answer for module $1 (attempt ${try} of 4): $(printf '%s' "$info" | tr '\n' ' ')" >&2
		sleep "$((try * 5))"
	done
	return 1
}

# Every Go module in the repository that a released program is built from.
for module in . clients/terraform; do
	go -C "$root/$module" mod download
	go -C "$root/$module" list -m -f '{{if and (not .Main) (not .Replace)}}{{.Path}} {{.Version}}{{end}}' all
done | sort -u | while read -r path version_of; do
	[ -n "$path" ] || continue
	module_info "${path}@${version_of}"
	dir="$(printf '%s' "$info" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
	zip="$(printf '%s' "$info" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Zip"])')"
	if grep -qs "Mozilla Public License.*2\.0" "$dir"/LICENSE* 2>/dev/null; then
		cp "$zip" "$work/$prefix/mpl-modules/$(printf '%s' "$path" | tr '/' '_')@${version_of}.zip"
	fi
done
[ -n "$(ls "$work/$prefix/mpl-modules")" ] || { echo "no Mozilla Public License module found; the list is broken" >&2; exit 1; }

epoch="$(git -C "$root" log -1 --format=%ct HEAD)"
python3 - "$work" "$prefix" "${out}/${prefix}.tar.gz" "$epoch" <<'PYEOF'
import gzip, os, sys, tarfile
work, prefix, destination, epoch = sys.argv[1:]
names = []
for folder, dirs, files in os.walk(os.path.join(work, prefix)):
    names += [os.path.join(folder, n) for n in files + [d for d in dirs if os.path.islink(os.path.join(folder, d))]]
def clean(info):
    info.mtime, info.uid, info.gid, info.uname, info.gname = int(epoch), 0, 0, "", ""
    return info
with open(destination, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
    with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(names):
            tar.add(name, arcname=os.path.relpath(name, work), recursive=False, filter=clean)
PYEOF
echo "${prefix}.tar.gz"
