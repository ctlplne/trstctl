#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Verify downloaded files using slsa-framework/verifier and the generator used by trstctl.
set -euo pipefail

tag="${1:-}"
tag_re='^v[0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.+-]+)?$'
if [[ $# -lt 3 || ! "$tag" =~ $tag_re ]]; then
  echo "usage: $0 <vX.Y.Z> <provenance.intoto.jsonl> <artifact> [artifact ...]" >&2
  exit 2
fi
shift

if ! command -v slsa-verifier >/dev/null; then
  echo "Install slsa-verifier from https://github.com/slsa-framework/verifier/releases" >&2
  exit 1
fi

generator='https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml'
revision='f7dd8c54c2067bafc12ca7a55595d5ee9b75204a'
builder="$generator@$revision"
signer="sigstore::https://token.actions.githubusercontent.com::$builder"

# The upstream registry expects a semantic-version tag. Bind this generator to
# the full commit in its signing certificate and retain the source repository check.
umask 077
policy_dir="$(mktemp -d)"
trap 'rm -f -- "$policy_dir/generator.yaml"; rmdir -- "$policy_dir"' EXIT
cat > "$policy_dir/generator.yaml" <<EOF
builders:
  - id: $generator
    signer: '$signer'
    sourceRepositoryBound: true
EOF

slsa-verifier build --level 3 --require-signatures --signer "$signer" \
  --builders "$policy_dir/generator.yaml" \
  --param "trusted_builders:[$builder]" \
  --param 'expected_source:github.com/ctlplne/trstctl' \
  --param "expected_tag:$tag" -- "$@"
