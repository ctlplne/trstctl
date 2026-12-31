#!/usr/bin/env bash
set -euo pipefail

supported_version="v8.30.1"
version="${TRSTCTL_GITLEAKS_VERSION:-${supported_version}}"
if [[ "${version}" == "${version#v}" ]]; then
  version="v${version}"
fi
if [[ "${version}" != "${supported_version}" ]]; then
  echo "trstctl supports Gitleaks ${supported_version} for the served secrets scan bridge; got ${version}" >&2
  exit 2
fi

asset_version="${version#v}"
os_name="$(uname -s | tr '[:upper:]' '[:lower:]')"
machine="$(uname -m)"

platform=""
expected_sha=""
case "${os_name}/${machine}" in
  linux/x86_64 | linux/amd64)
    platform="linux_x64"
    expected_sha="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  linux/i386 | linux/i686)
    platform="linux_x32"
    expected_sha="a87ba11adab22b4d6c6ea28b2da60f09154d5c2fdb44d4b07015d1e0433daecb"
    ;;
  linux/aarch64 | linux/arm64)
    platform="linux_arm64"
    expected_sha="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
    ;;
  linux/armv6l | linux/armv6)
    platform="linux_armv6"
    expected_sha="5c2a4ee657a27614e10352bed2b8f1018ef9b05fc6c037cf737776bbe1255766"
    ;;
  linux/armv7l | linux/armv7)
    platform="linux_armv7"
    expected_sha="8d39f0d94ba0d774b2282187656fb039a2d82893ec1fd6be7d7121aae759a57d"
    ;;
  darwin/x86_64 | darwin/amd64)
    platform="darwin_x64"
    expected_sha="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"
    ;;
  darwin/arm64 | darwin/aarch64)
    platform="darwin_arm64"
    expected_sha="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
    ;;
  *)
    echo "unsupported Gitleaks platform ${os_name}/${machine}" >&2
    exit 2
    ;;
esac

# Pinned release artifacts:
# gitleaks_8.30.1_linux_x64.tar.gz    551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
# gitleaks_8.30.1_linux_x32.tar.gz    a87ba11adab22b4d6c6ea28b2da60f09154d5c2fdb44d4b07015d1e0433daecb
# gitleaks_8.30.1_linux_arm64.tar.gz  e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
# gitleaks_8.30.1_linux_armv6.tar.gz  5c2a4ee657a27614e10352bed2b8f1018ef9b05fc6c037cf737776bbe1255766
# gitleaks_8.30.1_linux_armv7.tar.gz  8d39f0d94ba0d774b2282187656fb039a2d82893ec1fd6be7d7121aae759a57d
# gitleaks_8.30.1_darwin_x64.tar.gz   dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
# gitleaks_8.30.1_darwin_arm64.tar.gz b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
gobin="${GOBIN:-${root}/tools/bin}"
mkdir -p "${gobin}"

tmpdir="$(mktemp -d)"
cleanup() {
  rm -rf "${tmpdir}"
}
trap cleanup EXIT

asset="gitleaks_${asset_version}_${platform}.tar.gz"
base="https://github.com/gitleaks/gitleaks/releases/download/${version}"
archive="${tmpdir}/${asset}"
checksums="${tmpdir}/gitleaks_${asset_version}_checksums.txt"

# fetch downloads one release file. GitHub's release downloads answer 5xx in
# bursts (a 504 stopped the Security scans' gitleaks job twice on 2026-11-08),
# so a failed download is retried six times, ten seconds apart, within the
# job's time limit. The pinned checksums below still decide what is used.
fetch() {
  curl -fsSL --retry 6 --retry-all-errors --retry-delay 10 --connect-timeout 30 --max-time 300 "$1" -o "$2"
}

fetch "${base}/${asset}" "${archive}"
fetch "${base}/gitleaks_${asset_version}_checksums.txt" "${checksums}"
grep -E "^${expected_sha}[[:space:]]+${asset}$" "${checksums}" >/dev/null || {
  echo "pinned checksum for ${asset} does not match upstream checksums manifest" >&2
  exit 1
}

checksum_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "sha256sum or shasum is required to verify ${asset}" >&2
    exit 2
  fi
}

verify_checksum() {
  actual_sha="$(checksum_file "${archive}")"
  if [[ "${actual_sha}" != "${expected_sha}" ]]; then
    echo "checksum mismatch for ${asset}: got ${actual_sha}, want ${expected_sha}" >&2
    exit 1
  fi
}

verify_checksum
tar -xzf "${archive}" -C "${tmpdir}" gitleaks
install -m 0755 "${tmpdir}/gitleaks" "${gobin}/gitleaks"
echo "${gobin}/gitleaks"
