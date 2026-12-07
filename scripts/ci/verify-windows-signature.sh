#!/usr/bin/env bash
# verify-windows-signature.sh - accept a signed Windows artifact only when its
# Authenticode signature is valid, chains to the pinned CA, was made by the pinned
# signer (subject and certificate thumbprint) and, when given, signs the expected
# payload digest (N0076).
#
# usage: verify-windows-signature.sh <artifact> [<expected-authenticode-digest-hex>]
# The pin comes from scripts/ci/windows-signer-pin.env (or WINDOWS_CODESIGN_PIN_FILE),
# overridden by WINDOWS_CODESIGN_SIGNER_SUBJECT / _SIGNER_SHA256 / _CA_FILE.
set -euo pipefail

artifact="${1:?usage: verify-windows-signature.sh <artifact> [<expected-digest>]}"
expected_digest="${2:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
pin_file="${WINDOWS_CODESIGN_PIN_FILE:-$here/windows-signer-pin.env}"
fail() {
	echo "verify-windows-signature: $*" >&2
	exit 1
}

pin() { # pin KEY: the value of KEY=... in the pin file, never sourced
	[[ -f "$pin_file" ]] || return 0
	sed -n "s/^$1=//p" "$pin_file" | tail -n 1
}
subject="${WINDOWS_CODESIGN_SIGNER_SUBJECT:-$(pin SIGNER_SUBJECT)}"
thumbprint="${WINDOWS_CODESIGN_SIGNER_SHA256:-$(pin SIGNER_SHA256)}"
ca_file="${WINDOWS_CODESIGN_CA_FILE:-$(pin CA_FILE)}"
thumbprint="$(printf '%s' "$thumbprint" | tr -d ':' | tr 'A-F' 'a-f')"
[[ -s "$artifact" ]] || fail "artifact is missing or empty: $artifact"
command -v osslsigncode >/dev/null || fail "osslsigncode is required"
if [[ -z "$subject" && -z "$thumbprint" && -z "$ca_file" ]]; then
	# No signer is pinned. The signature must still exist and be valid; who made
	# it is not checked. A release does not wait for the pin (owner decision,
	# 2026-12-07); filling in the pin file turns the identity check on.
	if ! osslsigncode verify -in "$artifact" >/dev/null 2>&1; then
		fail "$(basename "$artifact") is unsigned or its signature is invalid"
	fi
	echo "verify-windows-signature: $(basename "$artifact") has a valid signature; no signer is pinned in $pin_file, so the signer's identity was not checked" >&2
	exit 0
fi
[[ -n "$subject" && "$thumbprint" =~ ^[0-9a-f]{64}$ && -n "$ca_file" ]] ||
	fail "the pinned signer identity in $pin_file is incomplete: set SIGNER_SUBJECT, SIGNER_SHA256 and CA_FILE together, or leave all three empty"
[[ "$ca_file" = /* ]] || ca_file="$root/$ca_file"
[[ -s "$ca_file" ]] || fail "pinned CA file is missing or empty"
[[ -s "$artifact" ]] || fail "artifact is missing or empty: $artifact"
command -v osslsigncode >/dev/null || fail "osslsigncode is required"
command -v openssl >/dev/null || fail "openssl is required"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# 1. The signature must exist, be valid and chain to the pinned CA only.
if ! osslsigncode verify -CAfile "$ca_file" -in "$artifact" >"$work/verify.txt" 2>&1; then
	fail "$(basename "$artifact") is unsigned, or its signature is invalid or does not chain to the pinned CA"
fi

# 2. The digest in the signature must be the digest of the file, and the expected one.
current="$(sed -n 's/^Current message digest[^:]*: *//p' "$work/verify.txt" | head -n 1 | tr 'A-F' 'a-f' | tr -d ' ')"
calculated="$(sed -n 's/^Calculated message digest[^:]*: *//p' "$work/verify.txt" | head -n 1 | tr 'A-F' 'a-f' | tr -d ' ')"
[[ -n "$current" && "$current" == "$calculated" ]] || fail "the signed digest does not match the artifact"
if [[ -n "$expected_digest" && "$current" != "$(printf '%s' "$expected_digest" | tr 'A-F' 'a-f')" ]]; then
	fail "the signed digest is not the digest of the built payload"
fi

# 3. The signer: subject and serial from the signature itself, then the pinned
# certificate (by thumbprint) among the embedded certificates must be that signer.
signer_subject="$(awk '/Signer #0:/{s=1;next} s&&/Subject:/{sub(/^[ \t]*Subject: */,"");print;exit}' "$work/verify.txt")"
signer_serial="$(awk '/Signer #0:/{s=1;next} s&&/Serial *:/{sub(/^.*Serial *: */,"");print;exit}' "$work/verify.txt" | tr 'a-f' 'A-F' | sed 's/^0*//')"
[[ -n "$signer_subject" && -n "$signer_serial" ]] || fail "could not read the signer from the signature"
[[ "$signer_subject" == "$subject" ]] || fail "the signature is valid but was made by an unexpected signer"
osslsigncode extract-signature -in "$artifact" -out "$work/sig.der" >/dev/null 2>&1 || fail "could not extract the signature"
openssl pkcs7 -inform DER -in "$work/sig.der" -print_certs 2>/dev/null |
	awk -v dir="$work" '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf("%s/cert%02d.pem", dir, n)} f{print > f}'
matched=""
for pem in "$work"/cert*.pem; do
	[[ -f "$pem" ]] || continue
	fp="$(openssl x509 -in "$pem" -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':' | tr 'A-F' 'a-f')"
	if [[ "$fp" == "$thumbprint" ]]; then
		serial="$(openssl x509 -in "$pem" -noout -serial | sed 's/^serial=//' | tr 'a-f' 'A-F' | sed 's/^0*//')"
		[[ "$serial" == "$signer_serial" ]] && matched=1
	fi
done
[[ -n "$matched" ]] || fail "the signature is valid but the signer certificate is not the pinned one"
echo "verify-windows-signature: $(basename "$artifact") signed by the pinned signer"
