#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Install the exact nfpm release that builds the .deb and .rpm packages. nfpm is a
# single static Go program that needs no network at run time. Every supported
# archive is pinned by version and SHA-256, so a moved or corrupt upstream asset
# fails closed before extraction. The version is fixed, never a moving one.
#
# Usage: TRSTCTL_NFPM_INSTALL_DIR=<dir> scripts/release/install-nfpm.sh
#   TRSTCTL_NFPM_DRY_RUN=1 prints the url and sha256 for this platform and exits.
set -euo pipefail

version="2.41.0"
install_dir="${TRSTCTL_NFPM_INSTALL_DIR:-}"
kernel="${TRSTCTL_NFPM_UNAME_S:-$(uname -s)}"
machine="${TRSTCTL_NFPM_UNAME_M:-$(uname -m)}"

case "${kernel}/${machine}" in
  Linux/x86_64)
    asset="nfpm_${version}_Linux_x86_64.tar.gz"
    sha256="2fec509cc508fd7688b03f1426747725e93e024ff3c94a7f02022a50ddaa6c04"
    ;;
  Linux/aarch64|Linux/arm64)
    asset="nfpm_${version}_Linux_arm64.tar.gz"
    sha256="22cfb3988ec33337468e39a661f6224d0e28e857b4d7e9af8b497d2d1cb955e0"
    ;;
  Darwin/x86_64)
    asset="nfpm_${version}_Darwin_x86_64.tar.gz"
    sha256="42c854d9d66e94246fc5112aaee17c93f222d92338f2dc140085fd4edd3003f3"
    ;;
  Darwin/arm64)
    asset="nfpm_${version}_Darwin_arm64.tar.gz"
    sha256="fa8cc9e52633c15cc171fa99d96fb7ac069f0ea3c200116139049f97d7813123"
    ;;
  *)
    echo "::error::unsupported nfpm platform ${kernel}/${machine}" >&2
    exit 1
    ;;
esac

url="https://github.com/goreleaser/nfpm/releases/download/v${version}/${asset}"
if [[ "${TRSTCTL_NFPM_DRY_RUN:-0}" == "1" ]]; then
  printf 'url=%s\nsha256=%s\n' "$url" "$sha256"
  exit 0
fi

if [[ -z "$install_dir" ]]; then
  echo "::error::TRSTCTL_NFPM_INSTALL_DIR must name a writable, run-owned directory" >&2
  exit 1
fi

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum -c -; else shasum -a 256 -c -; fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$install_dir"
curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$tmp/$asset"
printf '%s  %s\n' "$sha256" "$tmp/$asset" | sha256_check
tar -xzf "$tmp/$asset" -C "$tmp" nfpm
install -m 0755 "$tmp/nfpm" "$install_dir/nfpm"

if [[ -n "${GITHUB_PATH:-}" ]]; then
  printf '%s\n' "$install_dir" >> "$GITHUB_PATH"
fi
"$install_dir/nfpm" --version | grep -E '^GitVersion'
