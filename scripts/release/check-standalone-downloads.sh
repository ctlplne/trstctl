#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Read one uploaded asset name per line and require each supported standalone bundle.
set -euo pipefail
version="${1:?usage: check-standalone-downloads.sh <version tag>}"
version="${version#v}"
names="$(cat)"
for platform in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
  prefix="trstctl_${version}_${platform}"
  for suffix in .tar.gz .cdx.json _SHA256SUMS; do
    if ! grep -Fxq -- "${prefix}${suffix}" <<<"$names"; then
      echo "missing standalone release asset: ${prefix}${suffix}" >&2
      exit 1
    fi
  done
  direct="trstctl_${platform}.tar.gz"
  grep -Fxq -- "$direct" <<<"$names" || { echo "missing standalone release asset: $direct" >&2; exit 1; }
done
for asset in slsa-verifier-v0.1.2-darwin-amd64 slsa-verifier-v0.1.2-LICENSE.txt \
  slsa-verifier-v0.1.2-THIRD_PARTY_NOTICES.txt; do
  grep -Fxq -- "$asset" <<<"$names" || { echo "missing Intel macOS verifier asset: $asset" >&2; exit 1; }
done
