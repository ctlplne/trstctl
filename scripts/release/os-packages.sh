#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Build the Linux .deb and .rpm packages for the host agent (trstctl-agent) and
# the control plane (trstctl + trstctl-signer + trstctl-cli) from one exact
# commit, for amd64 and arm64. The packager is nfpm, pinned by version and
# SHA-256 in scripts/release/install-nfpm.sh; it needs no network to run.
#
# Usage: scripts/release/os-packages.sh <vX.Y.Z|candidate-name> <outdir>
#
# Environment:
#   TRSTCTL_PKG_ARCHES    architectures to build (default "amd64 arm64")
#   TRSTCTL_PKG_PRODUCTS  "agent", "server" or both (default "agent server")
#   TRSTCTL_NFPM          path of the pinned nfpm binary (default: nfpm on PATH)
#   LICENSE_KEYS_B64      license verifier keys linked into trstctl and trstctl-signer
#   TRSTCTL_PKG_PRIOR=1   build the N-1 lifecycle fixture instead: version 0.0.9
#                         and a different default configuration file, so an upgrade
#                         over it exercises the changed-configuration path. Never
#                         published.
set -euo pipefail

version_input="${1:?usage: os-packages.sh <vX.Y.Z|candidate-name> <outdir>}"
out="${2:?usage: os-packages.sh <vX.Y.Z|candidate-name> <outdir>}"
version="${version_input#v}"
case "$version" in
	"" | *[!A-Za-z0-9._-]*) echo "invalid release version" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
nfpm="${TRSTCTL_NFPM:-nfpm}"
command -v "$nfpm" >/dev/null 2>&1 || [ -x "$nfpm" ] || {
	echo "nfpm not found; run scripts/release/install-nfpm.sh (pinned by version and SHA-256)" >&2
	exit 2
}

prior="${TRSTCTL_PKG_PRIOR:-0}"
if [ "$prior" = 1 ]; then
	version="0.0.9"
	version_input="v0.0.9"
fi

# Package metadata versions sort a pre-release before its release with "~".
# A candidate name that is not a version becomes 0.0.0~<name>.
case "$version" in
	[0-9]*) pkg_version="${version/-/\~}" ;;
	*) pkg_version="0.0.0~$(printf '%s' "$version" | tr -c 'A-Za-z0-9.\n' '.')" ;;
esac

commit="$(git rev-parse HEAD)"
date="$(git log -1 --format=%cI "$commit")"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "$commit")"
export SOURCE_DATE_EPOCH
ldflags="-s -w -buildid= -X trstctl.com/trstctl/internal/buildinfo.version=${version_input} -X trstctl.com/trstctl/internal/buildinfo.commit=${commit} -X trstctl.com/trstctl/internal/buildinfo.date=${date}"
# The official agent release publisher, which official agents trust.
ldflags="${ldflags} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64:-}"
license_ldflags="${ldflags} -X trstctl.com/trstctl/internal/license.builtinPubKeysB64=${LICENSE_KEYS_B64:-}"
arches="${TRSTCTL_PKG_ARCHES:-amd64 arm64}"
products="${TRSTCTL_PKG_PRODUCTS:-agent server}"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The signed agent builds that the control plane serves for upgrades. A release
# must have them (TRSTCTL_REQUIRE_AGENT_KEY=1); other builds only when given a
# publisher key.
releases=""
if [ "$prior" != 1 ] && { [ "${TRSTCTL_REQUIRE_AGENT_KEY:-0}" = 1 ] || [ -n "${AGENT_RELEASE_KEY_FILE:-}" ]; }; then
	releases="${work}/agent-releases"
	scripts/release/agent-upgrade-bundle.sh "$version_input" "$releases"
fi

# The same builds as a download of their own, for a control plane that is not
# installed from these packages. It unpacks to <version>/ in a releases folder.
releases_archive="trstctl-agent-releases_${version}.tar.gz"
if [ -n "$releases" ]; then
	# With the license texts and notices of the programs inside, as every
	# download has them.
	scripts/release/legal-files.sh "$version_input" "${work}/releases-licenses" "$releases/$version_input"/trstctl-agent_*
	python3 -I - "$releases" "${work}/releases-licenses" "${out}/${releases_archive}" <<'PYEOF'
import gzip, sys, tarfile
from pathlib import Path

root, licenses, archive = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]


def plain(entry):
    entry.uid = entry.gid = entry.mtime = 0
    entry.uname = entry.gname = ""
    entry.mode = 0o755 if entry.isdir() else 0o644
    return entry


with open(archive, "wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=0) as packed:
    with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(root.rglob("*")):
            tar.add(path, path.relative_to(root).as_posix(), recursive=False, filter=plain)
        for path in sorted(licenses.rglob("*")):
            tar.add(path, ("licenses" / path.relative_to(licenses)).as_posix(), recursive=False, filter=plain)
PYEOF
fi

# Fill the maintainer-script templates for one product.
render_scripts() {
	local stage="$1" kind="$2" user="$3" unit="$4" conf="$5" confdir="$6"
	local script
	for script in preinstall postinstall preremove postremove; do
		sed \
			-e "s|@KIND@|${kind}|g" \
			-e "s|@USER@|${user}|g" \
			-e "s|@UNIT@|${unit}|g" \
			-e "s|@CONF@|${conf}|g" \
			-e "s|@STATE@|/var/lib/${user}|g" \
			-e "s|@CONFDIR@|${confdir}|g" \
			"deploy/linux/scripts/${script}.sh" >"${stage}/${script}.sh"
		chmod 0755 "${stage}/${script}.sh"
		sh -n "${stage}/${script}.sh"
	done
}

stage_conf() {
	local src="$1" dst="$2"
	cp "$src" "$dst"
	if [ "$prior" = 1 ]; then
		printf '# N-1 fixture default.\n' | cat - "$src" >"$dst"
	fi
}

artifacts=()
if [ -n "$releases" ]; then artifacts+=("$releases_archive"); fi
for arch in $arches; do
	case "$arch" in
		amd64) rpm_arch=x86_64 ;;
		arm64) rpm_arch=aarch64 ;;
		*) echo "unsupported package architecture: $arch" >&2; exit 2 ;;
	esac
	for product in $products; do
		stage="${work}/${product}_${arch}"
		mkdir -p "$stage"
		case "$product" in
			agent)
				echo ">> build trstctl-agent linux_${arch} at ${commit}"
				CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
					go build -trimpath -buildvcs=false -ldflags "$ldflags" \
					-o "${stage}/trstctl-agent" ./cmd/trstctl-agent
				cp deploy/linux/systemd/trstctl-agent.service "${stage}/trstctl-agent.service"
				cp deploy/linux/systemd/trstctl-agent-root.conf "${stage}/trstctl-agent-root.conf"
				cp deploy/linux/systemd/trstctl-agent-upgrade.service deploy/linux/systemd/trstctl-agent-upgrade.path "${stage}/"
				cp deploy/linux/scripts/agent-enable-root.sh "${stage}/agent-enable-root.sh"
				for helper in agent-allow-service agent-service-action agent-publish-postgresql agent-check-postgresql agent-upgrade-guard; do
					cp "deploy/linux/scripts/${helper}.sh" "${stage}/${helper}.sh"
				done
				chmod 0755 "${stage}"/agent-*.sh
				stage_conf deploy/linux/etc/agent.env "${stage}/agent.env"
				render_scripts "$stage" agent trstctl-agent trstctl-agent.service \
					/etc/trstctl-agent/agent.env /etc/trstctl-agent
				config="deploy/linux/nfpm-agent.yaml"
				pkg_name=trstctl-agent
				;;
			server)
				echo ">> build trstctl, trstctl-signer and trstctl-cli linux_${arch} at ${commit}"
				CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
					go build -trimpath -buildvcs=false -ldflags "$license_ldflags" \
					-o "${stage}/trstctl" ./cmd/trstctl
				CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
					go build -trimpath -buildvcs=false -ldflags "$license_ldflags" \
					-o "${stage}/trstctl-signer" ./cmd/trstctl-signer
				CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
					go build -trimpath -buildvcs=false -ldflags "$ldflags" \
					-o "${stage}/trstctl-authority" ./cmd/trstctl-authority
				CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
					go build -trimpath -buildvcs=false -ldflags "$ldflags" \
					-o "${stage}/trstctl-cli" ./cmd/trstctl-cli
				cp deploy/linux/systemd/trstctl.service "${stage}/trstctl.service"
				cp deploy/linux/systemd/trstctl-authority.service "${stage}/trstctl-authority.service"
				cp deploy/linux/scripts/server-service.sh "${stage}/server-service.sh"
				sh -n "${stage}/server-service.sh"
				stage_conf deploy/linux/etc/trstctl.env "${stage}/trstctl.env"
				cp deploy/evaluation/enterprise.env "${stage}/enterprise.env"
				cp deploy/evaluation/enterprise.json "${stage}/enterprise.json"
				render_scripts "$stage" server trstctl trstctl.service \
					/etc/trstctl/trstctl.env /etc/trstctl
				config="deploy/linux/nfpm-server.yaml"
				pkg_name=trstctl
				;;
			*) echo "unsupported package product: $product" >&2; exit 2 ;;
		esac
		case "$product" in
			agent) scripts/release/legal-files.sh "$version_input" "${stage}/licenses" "${stage}/trstctl-agent" ;;
			server)
				# The signed agent builds that the package carries are programs of it too.
				carried=()
				if [ -n "$releases" ]; then carried=("$releases/$version_input"/trstctl-agent_*); fi
				scripts/release/legal-files.sh "$version_input" "${stage}/licenses" --console \
					"${stage}/trstctl" "${stage}/trstctl-signer" "${stage}/trstctl-authority" "${stage}/trstctl-cli" ${carried[@]+"${carried[@]}"} ;;
		esac
		deb="${pkg_name}_${version}_${arch}.deb"
		rpm="${pkg_name}-${version}-1.${rpm_arch}.rpm"
		# Fill the definition's placeholders ourselves: the output must not depend
		# on how a given nfpm release expands environment variables.
		# The server package carries the signed builds, for a control plane
		# without internet access.
		entry=""
		if [ "$product" = server ] && [ -n "$releases" ]; then
			entry="  - src: ${releases}/\n    dst: /usr/share/trstctl/agent-releases/\n    type: tree"
		fi
		sed \
			-e "s|^# @AGENT_RELEASES@\$|${entry}|" \
			-e "s|\${PKG_STAGE}|${stage}|g" \
			-e "s|\${PKG_ARCH}|${arch}|g" \
			-e "s|\${PKG_VERSION}|${pkg_version}|g" \
			"$config" >"${stage}/nfpm.yaml"
		for packager in deb rpm; do
			target="$deb"
			if [ "$packager" = rpm ]; then target="$rpm"; fi
			"$nfpm" package --config "${stage}/nfpm.yaml" --packager "$packager" --target "${out}/${target}" >/dev/null
			artifacts+=("$target")
			echo "   ${target}"
		done
	done
done

# Fixture packages are never published, so they carry no manifest or checksums.
if [ "$prior" = 1 ]; then
	echo "trstctl N-1 fixture packages ready in ${out}"
	exit 0
fi

manifest="trstctl-packages_${version}_manifest.json"
python3 - "${out}/${manifest}" "$version_input" "$commit" "$date" "${artifacts[@]}" <<'PYEOF'
import json, sys
destination, version, commit, built_at, *artifacts = sys.argv[1:]
payload = {
    "schema_version": 1,
    "product": "trstctl-os-packages",
    "version": version,
    "source_commit": commit,
    "built_at": built_at,
    "artifacts": artifacts,
    "package_signature": "none",
    "credential_packaged": False,
    "trust_bundle_packaged": False,
}
with open(destination, "w", encoding="utf-8") as output:
    json.dump(payload, output, indent=2, sort_keys=True)
    output.write("\n")
PYEOF

checksums="trstctl-packages_${version}_SHA256SUMS"
(
	cd "$out"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "${artifacts[@]}" "$manifest" >"$checksums"
		sha256sum -c "$checksums"
	else
		shasum -a 256 "${artifacts[@]}" "$manifest" >"$checksums"
		shasum -a 256 -c "$checksums"
	fi
)
echo "trstctl Linux package assets ready in ${out}"
