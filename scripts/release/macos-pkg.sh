#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Build the macOS installer package for the host agent (a universal binary plus
# a LaunchDaemon) from one exact commit. Runs on macOS only: it needs lipo,
# pkgbuild and productbuild.
#
# Usage: scripts/release/macos-pkg.sh <vX.Y.Z|candidate-name> <outdir>
#
# Signing is a separate, optional step and needs the owner's Apple Developer ID
# certificates, which this script never creates or fetches:
#   PKG_SIGN_IDENTITY          "Developer ID Installer: ..." signs the installer
#                              package with productbuild --sign.
#   PKG_BINARY_SIGN_IDENTITY   "Developer ID Application: ..." signs the agent
#                              binary (hardened runtime, secure timestamp) before
#                              it is packaged; notarization requires it.
# With both empty (the default) the package is UNSIGNED and this script says so.
# Notarization is a third step after signing (xcrun notarytool submit --wait, then
# xcrun stapler staple); see docs/install.md. Nothing here handles credentials.
set -euo pipefail

version_input="${1:?usage: macos-pkg.sh <vX.Y.Z|candidate-name> <outdir>}"
out="${2:?usage: macos-pkg.sh <vX.Y.Z|candidate-name> <outdir>}"
version="${version_input#v}"
case "$version" in
	"" | *[!A-Za-z0-9._-]*) echo "invalid release version" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != Darwin ]; then
	echo "macos-pkg.sh needs macOS (lipo, pkgbuild, productbuild)" >&2
	exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
commit="$(git rev-parse HEAD)"
date="$(git log -1 --format=%cI "$commit")"
ldflags="-s -w -buildid= -X trstctl.com/trstctl/internal/buildinfo.version=${version_input} -X trstctl.com/trstctl/internal/buildinfo.commit=${commit} -X trstctl.com/trstctl/internal/buildinfo.date=${date}"
# The official agent release publisher, which official agents trust.
ldflags="${ldflags} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64:-}"

# The installer's version is dotted numbers; a pre-release or candidate name
# keeps its leading numeric part (or 0.0.0).
pkg_version="$(printf '%s' "$version" | sed -E 's/^([0-9]+(\.[0-9]+){0,2}).*/\1/')"
case "$pkg_version" in [0-9]*) ;; *) pkg_version=0.0.0 ;; esac

mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for arch in amd64 arm64; do
	echo ">> build trstctl-agent darwin_${arch} at ${commit}"
	CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" \
		go build -trimpath -buildvcs=false -ldflags "$ldflags" \
		-o "${work}/trstctl-agent_${arch}" ./cmd/trstctl-agent
done

payload="${work}/payload"
mkdir -p "$payload/usr/local/bin" "$payload/usr/local/libexec" \
	"$payload/usr/local/share/trstctl-agent" "$payload/Library/LaunchDaemons"
lipo -create -output "$payload/usr/local/bin/trstctl-agent" \
	"${work}/trstctl-agent_amd64" "${work}/trstctl-agent_arm64"
chmod 0755 "$payload/usr/local/bin/trstctl-agent"
if [ -n "${PKG_BINARY_SIGN_IDENTITY:-}" ]; then
	codesign --force --options runtime --timestamp \
		--sign "$PKG_BINARY_SIGN_IDENTITY" "$payload/usr/local/bin/trstctl-agent"
fi
# License texts, third-party notices and the source address of the agent.
scripts/release/legal-files.sh "$version_input" "$payload/usr/local/share/trstctl-agent/licenses" \
	"$payload/usr/local/bin/trstctl-agent"
install -m 0755 deploy/macos/trstctl-agent-launch "$payload/usr/local/libexec/trstctl-agent-launch"
install -m 0644 deploy/macos/agent.env "$payload/usr/local/share/trstctl-agent/agent.env.example"
install -m 0644 deploy/macos/io.trstctl.agent.plist "$payload/Library/LaunchDaemons/io.trstctl.agent.plist"
install -m 0755 deploy/macos/trstctl-agent-upgrade-guard "$payload/usr/local/libexec/trstctl-agent-upgrade-guard"
install -m 0644 deploy/macos/io.trstctl.agent.upgrade.plist "$payload/Library/LaunchDaemons/io.trstctl.agent.upgrade.plist"
plutil -lint "$payload/Library/LaunchDaemons/io.trstctl.agent.upgrade.plist" >/dev/null
plutil -lint "$payload/Library/LaunchDaemons/io.trstctl.agent.plist" >/dev/null
mkdir -p "${work}/scripts"
for script in preinstall postinstall; do
	sh -n "deploy/macos/scripts/${script}"
	install -m 0755 "deploy/macos/scripts/${script}" "${work}/scripts/${script}"
done
# Clear what extended attributes can be cleared (quarantine and the like).
xattr -cr "$payload" "${work}/scripts" 2>/dev/null || true

pkgbuild --root "$payload" --identifier io.trstctl.agent --version "$pkg_version" \
	--install-location / --scripts "${work}/scripts" --ownership recommended \
	"${work}/trstctl-agent-component.pkg" >/dev/null

# A developer Mac stamps every file it creates with a com.apple.provenance
# attribute that cannot be cleared, and the archiver turns it into ._ AppleDouble
# entries. A release build must not carry them; a local build only warns.
if pkgutil --payload-files "${work}/trstctl-agent-component.pkg" | grep -q '/\._'; then
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		echo "::error::the package payload carries ._ AppleDouble entries" >&2
		exit 1
	fi
	echo "warning: this host's extended attributes added ._ entries to the package; build the release package on a CI runner" >&2
fi

package="trstctl-agent_${version}_darwin_universal.pkg"
if [ -n "${PKG_SIGN_IDENTITY:-}" ]; then
	productbuild --package "${work}/trstctl-agent-component.pkg" --sign "$PKG_SIGN_IDENTITY" "${out}/${package}" >/dev/null
	signed=true
	pkgutil --check-signature "${out}/${package}"
else
	productbuild --package "${work}/trstctl-agent-component.pkg" "${out}/${package}" >/dev/null
	signed=false
	echo "::notice::${package} is UNSIGNED and not notarized. macOS Gatekeeper will warn; install it from a terminal with 'sudo installer -package ${package} -target /', or set PKG_SIGN_IDENTITY (and PKG_BINARY_SIGN_IDENTITY) and notarize it." >&2
fi
echo "   ${package}"

manifest="trstctl-agent-macos_${version}_manifest.json"
python3 - "${out}/${manifest}" "$version_input" "$commit" "$date" "$package" "$signed" <<'PYEOF'
import json, sys
destination, version, commit, built_at, package, signed = sys.argv[1:]
payload = {
    "schema_version": 1,
    "product": "trstctl-agent-macos",
    "version": version,
    "source_commit": commit,
    "built_at": built_at,
    "artifacts": [package],
    "package_signed": signed == "true",
    "notarized": False,
    "credential_packaged": False,
    "trust_bundle_packaged": False,
}
with open(destination, "w", encoding="utf-8") as output:
    json.dump(payload, output, indent=2, sort_keys=True)
    output.write("\n")
PYEOF

checksums="trstctl-agent-macos_${version}_SHA256SUMS"
(
	cd "$out"
	shasum -a 256 "$package" "$manifest" >"$checksums"
	shasum -a 256 -c "$checksums"
)
echo "trstctl macOS agent package ready in ${out}"
