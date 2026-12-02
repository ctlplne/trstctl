#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Package the tracked Action files with a checksum name unique to this asset.
set -euo pipefail

tag="${1:?usage: github-action-assets.sh <vX.Y.Z> <outdir>}"
out="${2:?usage: github-action-assets.sh <vX.Y.Z> <outdir>}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "Action archive requires a versioned release tag" >&2
	exit 2
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
archive="trstctl-github-action-${tag}.tar.gz"
checksums="trstctl-github-action-SHA256SUMS"

python3 - "$root" "$out/$archive" <<'PY'
import gzip
import pathlib
import subprocess
import sys
import tarfile

root = pathlib.Path(sys.argv[1])
destination = pathlib.Path(sys.argv[2])
epoch = int(subprocess.check_output(['git', '-C', str(root), 'show', '-s', '--format=%ct', 'HEAD']))
files = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z', 'clients/github-action']).split(b'\0')
files = sorted(pathlib.Path(item.decode()) for item in files if item)
if not files or not {'clients/github-action/action.yml', 'clients/github-action/README.md'} <= {str(p) for p in files}:
    raise SystemExit('required tracked Action files are missing')

with destination.open('wb') as raw:
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.GNU_FORMAT) as archive:
            for relative in files:
                source = root / relative
                if not source.is_file() or source.is_symlink():
                    raise SystemExit(f'Action source is not a regular file: {relative}')
                entry = archive.gettarinfo(str(source), arcname=str(relative))
                entry.mtime = epoch
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ''
                with source.open('rb') as content:
                    archive.addfile(entry, content)
PY

(
	cd "$out"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$archive" > "$checksums"
		sha256sum -c "$checksums"
	else
		shasum -a 256 "$archive" > "$checksums"
		shasum -a 256 -c "$checksums"
	fi
)
