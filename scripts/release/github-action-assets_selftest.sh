#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Check the Action archive and its distinct release checksum asset.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$root/scripts/release/github-action-assets.sh" v42.7.3 "$work/first"
"$root/scripts/release/github-action-assets.sh" v42.7.3 "$work/second"

python3 - "$root" "$work" <<'PY'
import hashlib
import pathlib
import subprocess
import sys
import tarfile

root, work = map(pathlib.Path, sys.argv[1:])
archive_name = 'trstctl-github-action-v42.7.3.tar.gz'
checksum_name = 'trstctl-github-action-SHA256SUMS'
expected = subprocess.check_output(['git', '-C', str(root), 'ls-files', 'clients/github-action'], text=True).splitlines()
first = work / 'first'
second = work / 'second'
assert {p.name for p in first.iterdir()} == {archive_name, checksum_name}
assert {p.name for p in first.iterdir()}.isdisjoint({'SHA256SUMS'})
assert (first / archive_name).read_bytes() == (second / archive_name).read_bytes()
assert (first / checksum_name).read_bytes() == (second / checksum_name).read_bytes()
digest, listed = (first / checksum_name).read_text().strip().split(maxsplit=1)
assert listed == archive_name
assert digest == hashlib.sha256((first / archive_name).read_bytes()).hexdigest()
with tarfile.open(first / archive_name, 'r:gz') as bundle:
    legal = ['clients/github-action/LICENSE', 'clients/github-action/SOURCE.txt']
    assert bundle.getnames() == expected + legal
    assert bundle.extractfile(legal[0]).read().startswith(b'Mozilla Public License Version 2.0\n')
    for relative in expected:
        assert bundle.extractfile(relative).read() == (root / relative).read_bytes()
PY

if "$root/scripts/release/github-action-assets.sh" v42.7 "$work/invalid" > "$work/invalid.log" 2>&1; then
	echo 'Action package accepted an incomplete version' >&2
	exit 1
fi
echo 'github Action assets selftest: ok'
