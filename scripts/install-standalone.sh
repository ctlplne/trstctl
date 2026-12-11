#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Install the verified control plane, signer, agent and CLI as one release.
set -euo pipefail
umask 077

fail() { printf 'trstctl install: %s\n' "$*" >&2; exit 1; }

verifier_digest() {
  case "$1" in
    linux_amd64)  echo 6c30df2f7ae51057f226bb44c570e60d324cd00ff11569f6a42f2a731cb36a71 ;;
    linux_arm64)  echo bc43aaa1a1ceed908538cc5ff032dc36209512243c5be372030f0fdf7fc6508a ;;
    darwin_arm64) echo 134b4185cc2a0f5dfbd0bb810dc6395a1e2c4dfe0f3351d600c95ec97fc5d996 ;;
    darwin_amd64) echo 6af65b0042d3ef95a38f6e8b8181af28bce4efcf4b74865558626a9f5820912b ;;
    *) fail "Unknown verifier platform $1" ;;
  esac
}

if [[ "${1:-}" == --verifier-sha256 && $# == 2 ]]; then
  verifier_digest "$2"
  exit 0
fi
[[ $# -le 1 ]] || fail "Usage: install-standalone.sh [vX.Y.Z]"
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)                platform=linux_amd64 ;;
  Linux/aarch64|Linux/arm64)   platform=linux_arm64 ;;
  Darwin/x86_64)               platform=darwin_amd64 ;;
  Darwin/arm64)                platform=darwin_arm64 ;;
  *) fail "Standalone bundles support Linux and macOS on Intel/AMD64 or ARM64." ;;
esac
if command -v sha256sum >/dev/null; then
  digest=(sha256sum)
else
  command -v shasum >/dev/null || fail "Install sha256sum or shasum to verify this release."
  digest=(shasum -a 256)
fi
project=https://github.com/ctlplne/trstctl
curl_args=(--fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 300)
tag="${1:-}"
release_files="${TRSTCTL_RELEASE_DIR:-}"
if [[ -n "$release_files" ]]; then
  [[ -n "$tag" && -d "$release_files" ]] || fail "A staged release needs a version tag and an existing TRSTCTL_RELEASE_DIR."
  release_files="$(cd "$release_files" && pwd -P)"
fi
if [[ -z "$tag" ]]; then
  latest="$(curl "${curl_args[@]}" --head --output /dev/null --write-out '%{url_effective}' "$project/releases/latest")"
  [[ "$latest" == "$project/releases/tag/"* ]] || fail "Could not resolve the latest published trstctl release."
  tag="${latest##*/}"
fi
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || fail "Expected a version tag such as v0.7.2."
assets="$project/releases/download/$tag"
root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"
[[ "$root" == /* && "$root" != / ]] || fail "TRSTCTL_INSTALL_DIR must be an absolute application directory."
mkdir -p "$root"
root="$(cd "$root" && pwd -P)"
[[ "$root" != / ]] || fail "Choose a dedicated application directory."
check_directory() {
  local dir="$1" mode
  [[ -d "$dir" && -O "$dir" && ! -L "$dir" ]] || fail "Choose a directory owned by your account: $dir"
  case "$platform" in
    darwin_*) mode="$(stat -f '%Lp' "$dir")" ;;
    *)        mode="$(stat -c '%a' "$dir")" ;;
  esac
  (( (8#$mode & 022) == 0 )) || fail "Choose a private installation directory. Other accounts can write to $dir."
}
check_directory "$root"
[[ ! -L "$root/versions" ]] || fail "Choose a directory with a local versions folder."
mkdir -p "$root/versions"
check_directory "$root/versions"
if [[ -L "$root/bin" ]]; then
  previous="$(readlink "$root/bin")"
  [[ "$previous" =~ ^versions/v[A-Za-z0-9.+-]+$ ]] || fail "$root/bin points outside the installed releases."
elif [[ -e "$root/bin" ]]; then
  fail "$root/bin already exists. Choose an unused TRSTCTL_INSTALL_DIR."
fi
work="$(mktemp -d "$root/.install.XXXXXXXX")"
release_dir=
cleanup() {
  rm -rf -- "$work"
  if [[ -n "$release_dir" ]]; then rm -rf -- "$release_dir"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
fetch() {
  curl "${curl_args[@]}" --output "$2" "$1" || fail "Could not download $2. Check $project/releases/tag/$tag for published files."
}
release_asset() {
  if [[ -z "$release_files" ]]; then
    fetch "$assets/$1" "$2"
  else
    [[ -f "$release_files/$1" && ! -L "$release_files/$1" ]] || fail "Missing staged release file $1"
    cp "$release_files/$1" "$2"
  fi
}
check_digest() {
  local actual
  actual="$("${digest[@]}" "$2")"
  [[ "${actual%% *}" == "$1" ]] || fail "SHA-256 mismatch for $2"
}
prefix="trstctl_${tag#v}_$platform"
printf 'Downloading %s for %s\n' "$tag" "$platform"
for file in "$prefix.tar.gz" "$prefix.cdx.json" "${prefix}_SHA256SUMS" trstctl-standalone.intoto.jsonl; do
  release_asset "$file" "$file"
done

mkdir tools
verifier="slsa-verifier-v0.1.2-${platform/_/-}"
if [[ "$platform" == darwin_amd64 ]]; then
  release_asset "$verifier" tools/slsa-verifier
else
  fetch "https://github.com/slsa-framework/verifier/releases/download/v0.1.2/$verifier" tools/slsa-verifier
fi
check_digest "$(verifier_digest "$platform")" tools/slsa-verifier
chmod 700 tools/slsa-verifier
policy_revision=95fbd9ddb849ea4f61e190260d7bb5792bcbda8b
fetch "https://raw.githubusercontent.com/ctlplne/trstctl/$policy_revision/scripts/verify-release-artifact.sh" verify-release-artifact.sh
check_digest 1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf verify-release-artifact.sh
printf 'Verifying the signed build record, release tag and file checksums\n'
PATH="$work/tools:$PATH" bash verify-release-artifact.sh "$tag" trstctl-standalone.intoto.jsonl "$prefix.tar.gz" "$prefix.cdx.json" "${prefix}_SHA256SUMS"
"${digest[@]}" "$prefix.tar.gz" "$prefix.cdx.json" > computed-sums
cmp -s computed-sums "${prefix}_SHA256SUMS" || fail "The archive or software inventory failed its signed checksum."

programs=(trstctl trstctl-signer trstctl-agent trstctl-cli)
target_pair="${platform%_*}/${platform#*_}"
printf '%s\n' "${programs[@]}" > expected-files
tar -tzf "$prefix.tar.gz" > archive-files
cmp -s expected-files archive-files || fail "Unexpected standalone archive contents."
tar -tvzf "$prefix.tar.gz" | awk 'substr($0,1,1)!="-" {exit 1}' || fail "The archive must contain four regular files."
release_dir="$(mktemp -d "$root/versions/$tag.XXXXXXXX")"
tar -xzf "$prefix.tar.gz" -C "$release_dir"
same=true
for p in "${programs[@]}"; do
  version="$("$release_dir/$p" --version)"
  [[ "$version" == "$p $tag (commit "*", $target_pair, "*")" ]] || fail "$p reported an unexpected release or platform."
  if ! cmp -s "$root/bin/$p" "$release_dir/$p"; then same=false; fi
done
if [[ "$same" != true ]]; then
  ln -s "versions/${release_dir##*/}" "$work/new-bin"
  # Once the switch starts, preserve the complete version even on interruption.
  release_dir=
  case "$platform" in
    darwin_*) mv -fh "$work/new-bin" "$root/bin" ;;
    *)        mv -Tf "$work/new-bin" "$root/bin" ;;
  esac
fi
printf 'Installed %s. Your four executables are in %s/bin\n' "$tag" "$root"
printf 'First start: %s/blob/%s/docs/getting-started.md#bare-binary-first-boot\n' "$project" "$tag"
