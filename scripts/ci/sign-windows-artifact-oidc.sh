#!/usr/bin/env bash
# sign-windows-artifact-oidc.sh — send one Windows artifact to an operator-owned
# Authenticode signing service that authenticates this GitHub Actions job through
# OIDC and signs inside an HSM/cloud code-signing boundary.
#
# Required environment:
#   WINDOWS_CODESIGN_URL       HTTPS endpoint that accepts artifact bytes and
#                              returns the signed artifact bytes.
#   ACTIONS_ID_TOKEN_*         Provided by GitHub when the job has id-token: write.
# Optional environment:
#   WINDOWS_CODESIGN_AUDIENCE  OIDC audience for the signing service.
#
# The signed copy replaces the built artifact only when (N0076):
#   - it carries the same payload the runner built (digest taken locally before the
#     upload, never from the signer), and
#   - scripts/ci/verify-windows-signature.sh accepts it: a valid signature that
#     chains to the pinned CA and was made by the pinned signer certificate.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
artifact="${1:?usage: sign-windows-artifact-oidc.sh <artifact>}"
url="${WINDOWS_CODESIGN_URL:?WINDOWS_CODESIGN_URL must point at the remote Authenticode signer}"
case "$url" in
https://?*) ;;
*)
	echo "sign-windows-artifact-oidc: WINDOWS_CODESIGN_URL must be an https:// URL" >&2
	exit 1
	;;
esac
audience="${WINDOWS_CODESIGN_AUDIENCE:-trstctl-windows-codesign}"
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?GitHub OIDC request URL is missing; job needs id-token: write}"
: "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?GitHub OIDC request token is missing; job needs id-token: write}"

if [[ ! -s "$artifact" ]]; then
	echo "sign-windows-artifact-oidc: artifact is missing or empty: $artifact" >&2
	exit 1
fi

# payload_fingerprint prints a signature-independent identity of the built payload:
# the Authenticode image digest of a PE file, or the digest of every table and
# stream of an MSI except its signature streams (msitools).
payload_fingerprint() {
	local file="$1" magic dump
	magic="$(od -An -tx1 -N8 "$file" | tr -d ' \n')"
	case "$magic" in
	4d5a*) echo "pe:$(python3 -I "$here/windows-payload-fingerprint.py" "$file")" ;;
	d0cf11e0a1b11ae1)
		command -v msidump >/dev/null || {
			echo "sign-windows-artifact-oidc: msidump (msitools) is required to bind an MSI" >&2
			return 1
		}
		dump="$(mktemp -d)"
		msidump --stream --table --directory "$dump" "$file" >/dev/null
		echo "msi:$(cd "$dump" && find . -type f ! -iname '*DigitalSignature*' -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
		rm -rf "$dump"
		;;
	*) return 1 ;;
	esac
}

before="$(payload_fingerprint "$artifact")" || {
	echo "sign-windows-artifact-oidc: artifact is neither a PE image nor an MSI: $artifact" >&2
	exit 1
}

audience_q="$(jq -rn --arg v "$audience" '$v|@uri')"
jwt="$(
	curl -fsSL --proto '=https' --tlsv1.2 \
		-H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
		"${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${audience_q}" |
		jq -er '.value'
)"

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

curl -fsS --proto '=https' --tlsv1.2 --max-redirs 0 \
	-X POST \
	-H "Authorization: Bearer ${jwt}" \
	-H "Content-Type: application/octet-stream" \
	-H "X-Trstctl-Artifact: $(basename "$artifact")" \
	--data-binary @"$artifact" \
	"$url" \
	-o "$tmp"

if [[ ! -s "$tmp" ]]; then
	echo "sign-windows-artifact-oidc: remote signer returned an empty artifact for $artifact" >&2
	exit 1
fi

# A signature is only appended to the same payload: the response must be the same
# kind of file and carry exactly the payload built here (N0076). The expected value
# was computed from the local build before the upload; the signer cannot influence it.
after="$(payload_fingerprint "$tmp")" || {
	echo "sign-windows-artifact-oidc: remote signer response is not a signed copy of $artifact" >&2
	exit 1
}
if [[ "$after" != "$before" ]]; then
	echo "sign-windows-artifact-oidc: remote signer response does not carry the payload that was built from $artifact" >&2
	exit 1
fi
# The signature itself: valid, chained to the pinned CA, made by the pinned signer.
"$here/verify-windows-signature.sh" "$tmp"

mv "$tmp" "$artifact"
trap - EXIT
