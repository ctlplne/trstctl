#!/usr/bin/env bash
#
# Verify a published trstctl image before you run it: confirm its keyless cosign
# signature was produced by this repo's release workflow FOR THE TAG YOU ASKED
# FOR, and that it carries the CycloneDX SBOM attestation. This is the
# signature-on-install check.
#
# Usage: scripts/verify-image.sh ghcr.io/ctlplne/trstctl:<tag>
#        scripts/verify-image.sh ghcr.io/ctlplne/trstctl:<tag>@sha256:<digest>
#        TRSTCTL_RELEASE_TAG=<tag> scripts/verify-image.sh ghcr.io/ctlplne/trstctl@sha256:<digest>
#
# The last line printed is `verified: <repository>@sha256:<digest>`. Deploy and
# bundle by that digest: a tag can be moved after this check, a digest cannot.
set -euo pipefail

image="${1:-}"
if [ -z "$image" ]; then
  echo "usage: $0 <image-ref>   e.g. ghcr.io/ctlplne/trstctl:v0.1.0" >&2
  exit 2
fi

# Split repository, tag and digest. The tag names the release whose workflow run
# must have signed the image, so a reference without one cannot be checked.
digest=""
ref="$image"
case "$ref" in
  *@sha256:*) digest="${ref##*@}"; ref="${ref%@*}" ;;
esac
last="${ref##*/}"
case "$last" in
  *:*) tag="${last##*:}"; repository="${ref%:*}" ;;
  *) tag=""; repository="$ref" ;;
esac
if [ -z "$tag" ] && [ -n "$digest" ]; then
  # A digest-pinned reference carries no tag; name the release it belongs to.
  tag="${TRSTCTL_RELEASE_TAG:-}"
fi
if ! printf '%s' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$'; then
  echo "::error::the image reference must name a release tag (vX.Y.Z), or set TRSTCTL_RELEASE_TAG for a digest-only reference; got '${image}'" >&2
  exit 2
fi
if [ -n "$digest" ] && ! printf '%s' "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
  echo "::error::malformed image digest in '${image}'" >&2
  exit 2
fi

command -v cosign >/dev/null 2>&1 || {
  echo "::error::cosign is required (https://docs.sigstore.dev/cosign/installation/)" >&2
  exit 1
}

# The identity is the release workflow run for exactly this tag, asserted by
# GitHub's OIDC issuer. A registry writer who re-points the tag at an older
# signed release fails here: that image was signed for the older tag.
org='ctlplne'
identity="https://github.com/${org}/trstctl/.github/workflows/release.yml@refs/tags/${tag}"
issuer='https://token.actions.githubusercontent.com'

subject="${repository}:${tag}"
if [ -n "$digest" ]; then
  subject="${repository}@${digest}"
fi

echo ">> verifying cosign signature for ${subject} (release ${tag})"
payload="$(cosign verify "$subject" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer")"
signed="$(printf '%s' "$payload" | grep -Eo '"docker-manifest-digest" *: *"sha256:[0-9a-f]{64}"' | grep -Eo 'sha256:[0-9a-f]{64}' | sort -u)"
if [ -z "$signed" ] || [ "$(printf '%s\n' "$signed" | wc -l | tr -d ' ')" != 1 ]; then
  echo "::error::cosign did not report exactly one signed manifest digest" >&2
  exit 1
fi
if [ -n "$digest" ] && [ "$digest" != "$signed" ]; then
  echo "::error::the signed digest ${signed} is not the requested ${digest}" >&2
  exit 1
fi
digest="$signed"
echo ">> signature OK"

# The attestation is checked on the digest the signature covered, never on the
# tag again, so both checks are about one image.
echo ">> verifying the CycloneDX SBOM attestation"
cosign verify-attestation "${repository}@${digest}" \
  --type cyclonedx \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" >/dev/null
echo ">> SBOM attestation OK"

echo ">> ${repository}@${digest} is signed by the trstctl release workflow for ${tag} and ships an SBOM"
echo ">> pull, bundle and deploy by this digest, not by the tag"
echo "verified: ${repository}@${digest}"
