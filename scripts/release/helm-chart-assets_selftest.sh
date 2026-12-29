#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$root/scripts/release/helm-chart-assets.sh" v42.7.3 "$tmp"
chart="$tmp/trstctl-42.7.3.tgz"
test -s "$chart"
test -s "$chart.sha256"
metadata="$(helm show chart "$chart")"
printf '%s\n' "$metadata" | grep -qx 'version: 42.7.3'
printf '%s\n' "$metadata" | grep -Eq '^appVersion: "?42\.7\.3"?$'
members="$(tar -tzf "$chart")"
for name in LICENSE NOTICE SOURCE.txt; do
	grep -qx "trstctl/$name" <<<"$members"
done
if "$root/scripts/release/helm-chart-assets.sh" v42.7 "$tmp" >"$tmp/invalid.log" 2>&1; then
	echo "expected unsupported chart version to be refused" >&2
	exit 1
fi
echo "ok: release chart carries the exact release version and checksum"
