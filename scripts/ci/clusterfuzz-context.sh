#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# Target discovery happens after Docker applies its ignore rules. Compare the
# exported files with the checkout so an incomplete context cannot pass CI.
git -C "$root" grep -lzE '^func Fuzz[A-Za-z0-9_]+\(' -- \
  ':(top,glob)internal/**/*_test.go' ':(top,glob)ee/**/*_test.go' > "$scratch/registered"
docker buildx build --file "$root/.clusterfuzzlite/Dockerfile" --target source-context \
  --output "type=local,dest=$scratch/export" "$root"

count=0
while IFS= read -r -d '' file; do
  if ! cmp -s "$root/$file" "$scratch/export/$file"; then
    echo "ClusterFuzz build context is missing the checked-out contents of $file" >&2
    exit 1
  fi
  count=$((count + 1))
done < "$scratch/registered"
echo "Verified $count registered source files in the ClusterFuzz build context"
