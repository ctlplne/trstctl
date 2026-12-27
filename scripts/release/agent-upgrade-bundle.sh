#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Build the agent for every upgradable platform and sign each build with the
# official agent release key, into <releases-dir>/<version>/.
#
# Usage: scripts/release/agent-upgrade-bundle.sh <version> <releases-dir>
#
# Environment (both required):
#   AGENT_RELEASE_PUBLIC_KEY_B64  base64 of the public key PEM; linked into the builds
#   AGENT_RELEASE_KEY_FILE        the private key PEM, readable only by this job
#
# It fails when there is no key, when the public key is one that appears in the
# repository (a test key, whose private half anybody can read), when the private
# key does not belong to it, and when a build does not trust exactly that key.
set -euo pipefail

version="${1:?usage: agent-upgrade-bundle.sh <version> <releases-dir>}"
releases="${2:?usage: agent-upgrade-bundle.sh <version> <releases-dir>}"
fail() { echo "agent-upgrade-bundle: $*" >&2; exit 1; }
[ -n "${AGENT_RELEASE_PUBLIC_KEY_B64:-}" ] || fail "no official agent release key: set AGENT_RELEASE_PUBLIC_KEY_B64"
[ -r "${AGENT_RELEASE_KEY_FILE:-}" ] || fail "no signing key: set AGENT_RELEASE_KEY_FILE"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf '%s' "$AGENT_RELEASE_PUBLIC_KEY_B64" | openssl base64 -d -A >"$work/release.pub"
body="$(grep -v -- '-----' "$work/release.pub" | head -n 1)"
[ -n "$body" ] || fail "AGENT_RELEASE_PUBLIC_KEY_B64 is not a public key"
if git grep -qF -- "$body"; then
	fail "this public key is in the repository; an official build must not trust a test key"
fi
fingerprint="$(go run ./tools/agentsign trust -pub "$work/release.pub" | awk '{print $NF}')"

commit="$(git rev-parse HEAD)"
date="$(git log -1 --format=%cI "$commit")"
ldflags="-s -w -buildid= -X trstctl.com/trstctl/internal/buildinfo.version=${version} -X trstctl.com/trstctl/internal/buildinfo.commit=${commit} -X trstctl.com/trstctl/internal/buildinfo.date=${date} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64}"
mkdir -p "$releases/$version"
for platform in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64 windows_amd64 windows_arm64; do
	suffix=""
	[ "${platform%%_*}" = windows ] && suffix=".exe"
	CGO_ENABLED=0 GOOS="${platform%%_*}" GOARCH="${platform##*_}" \
		go build -trimpath -buildvcs=false -ldflags "$ldflags" \
		-o "$releases/$version/trstctl-agent_${platform}${suffix}" ./cmd/trstctl-agent
done
go run ./tools/agentsign sign -releases "$releases" -version "$version" -key "$AGENT_RELEASE_KEY_FILE"
go run ./tools/agentsign check -releases "$releases" -version "$version" -pub "$work/release.pub"

# The build for this machine says which keys it trusts.
host="$releases/$version/trstctl-agent_$(go env GOHOSTOS)_$(go env GOHOSTARCH)"
[ -x "$host" ] || fail "cannot run a build on this machine to check what it trusts"
[ "$("$host" upgrade-keys)" = "$fingerprint" ] || fail "the build does not trust exactly the official key"
echo "signed agent builds of $version are in $releases/$version"
