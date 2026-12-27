#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Copies this checkout without the folder ee/ and runs the ordinary `make web`
# in the copy: the build that anybody gets from the Core's sources. The checkout
# is not changed. The copy stays, so that you can look at the result.
set -euo pipefail
repo="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
copy="$(mktemp -d "${TMPDIR:-/tmp}/trstctl-core.XXXXXX")"
cd "$repo"
git ls-files --cached --others --exclude-standard |
	while IFS= read -r file; do
		case "$file" in ee/*) ;; *) if [[ -e "$file" || -L "$file" ]]; then printf '%s\n' "$file"; fi ;; esac
	done |
	tar -cf - -T - | tar -xf - -C "$copy"
make -C "$copy" web
printf 'Core console built without ee/ in %s/internal/webui/dist\n' "$copy"
