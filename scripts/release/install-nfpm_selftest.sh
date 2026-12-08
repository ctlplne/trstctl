#!/usr/bin/env bash
# Prove the nfpm installer maps platforms to the real release asset names, pins
# every archive, and rejects unsupported platforms before any download.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
installer="$here/install-nfpm.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
base=https://github.com/goreleaser/nfpm/releases/download/v2.41.0

expect() {
  local kernel="$1" machine="$2" asset="$3" sha="$4"
  TRSTCTL_NFPM_DRY_RUN=1 TRSTCTL_NFPM_UNAME_S="$kernel" TRSTCTL_NFPM_UNAME_M="$machine" \
    "$installer" > "$tmp/out"
  grep -Fxq "url=${base}/${asset}" "$tmp/out"
  grep -Fxq "sha256=${sha}" "$tmp/out"
}

expect Linux x86_64 nfpm_2.41.0_Linux_x86_64.tar.gz 2fec509cc508fd7688b03f1426747725e93e024ff3c94a7f02022a50ddaa6c04
expect Linux aarch64 nfpm_2.41.0_Linux_arm64.tar.gz 22cfb3988ec33337468e39a661f6224d0e28e857b4d7e9af8b497d2d1cb955e0
expect Darwin arm64 nfpm_2.41.0_Darwin_arm64.tar.gz fa8cc9e52633c15cc171fa99d96fb7ac069f0ea3c200116139049f97d7813123
expect Darwin x86_64 nfpm_2.41.0_Darwin_x86_64.tar.gz 42c854d9d66e94246fc5112aaee17c93f222d92338f2dc140085fd4edd3003f3

if TRSTCTL_NFPM_DRY_RUN=1 TRSTCTL_NFPM_UNAME_S=Plan9 TRSTCTL_NFPM_UNAME_M=mips \
  "$installer" > "$tmp/unsupported.out" 2> "$tmp/unsupported.err"; then
  echo "expected unsupported nfpm platform to fail" >&2
  exit 1
fi
grep -Fq 'unsupported nfpm platform Plan9/mips' "$tmp/unsupported.err"

echo "install-nfpm self-test: PASS"
