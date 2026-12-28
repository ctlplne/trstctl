#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Package the chart with the release version and verify its default image version.
set -euo pipefail

tag="${1:?usage: helm-chart-assets.sh <vX.Y.Z> <outdir>}"
out="${2:?usage: helm-chart-assets.sh <vX.Y.Z> <outdir>}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "release chart version must be a versioned tag" >&2
	exit 2
fi
version="${tag#v}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
# The chart carries the license and the source address beside its templates.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -R deploy/helm/trstctl "$work/trstctl"
scripts/release/legal-files.sh "$tag" "$work/legal" --source-only
cp "$work"/legal/* "$work/trstctl/"
helm package "$work/trstctl" --destination "$out" --version "$version" --app-version "$version"
chart="$out/trstctl-$version.tgz"
test -s "$chart"
metadata="$(helm show chart "$chart")"
for field in version appVersion; do
	actual="$(printf '%s\n' "$metadata" | awk -F ': ' -v field="$field" '$1 == field {gsub(/\"/, "", $2); print $2}')"
	if [ "$actual" != "$version" ]; then
		echo "packaged chart $field is '$actual', expected '$version'" >&2
		exit 1
	fi
done
(
	cd "$out"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$(basename "$chart")" > "$(basename "$chart").sha256"
		sha256sum -c "$(basename "$chart").sha256"
	else
		shasum -a 256 "$(basename "$chart")" > "$(basename "$chart").sha256"
		shasum -a 256 -c "$(basename "$chart").sha256"
	fi
)
