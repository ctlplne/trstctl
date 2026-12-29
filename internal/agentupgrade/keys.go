// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// officialPublisherKeysB64 carries the comma-separated, base64-encoded PEM
// Ed25519 public keys of the official agent release publisher, linked into
// official builds only:
//
//	-X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=$(base64 -w0 agent-release.pub)
//
// A build made without it trusts no publisher until its owner names one.
var officialPublisherKeysB64 string

// ErrNoPublisherKey says that this build trusts no release publisher.
var ErrNoPublisherKey = errors.New("this build has no official release key; name your publisher's public key with --upgrade-publisher-key or upgrade-setup --key")

// ParsePublisherKey reads exactly one Ed25519 PUBLIC KEY PEM block and returns
// its PKIX DER.
func ParsePublisherKey(raw []byte) ([]byte, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("want one Ed25519 PUBLIC KEY PEM block")
	}
	key, err := crypto.ParsePublicKeyPEM(raw)
	if err != nil || key.Algorithm != crypto.Ed25519 {
		return nil, errors.New("want one Ed25519 PUBLIC KEY PEM block")
	}
	return key.DER, nil
}

// OfficialPublisherKeys returns the DER of every official release key linked
// into this build. A damaged entry is skipped, so verification fails closed.
func OfficialPublisherKeys() [][]byte {
	var out [][]byte
	for _, part := range strings.Split(officialPublisherKeysB64, ",") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(part))
		if err != nil || len(raw) == 0 {
			continue
		}
		if der, err := ParsePublisherKey(raw); err == nil {
			out = append(out, der)
		}
	}
	return out
}

// PublisherKeyFingerprint names a key without printing it.
func PublisherKeyFingerprint(der []byte) string { return crypto.SHA256Hex(der) }

// VerifyWithAnyKey accepts an artifact that one of the trusted keys signed.
func VerifyWithAnyKey(a Artifact, version string, keys [][]byte) error {
	if len(keys) == 0 {
		return ErrNoPublisherKey
	}
	var last error
	for _, key := range keys {
		if last = VerifyArtifactSignature(a, version, key); last == nil {
			return nil
		}
	}
	return last
}

// CompareVersions orders two release versions of the form vMAJOR.MINOR.PATCH,
// with an optional -prerelease that sorts before its release. ok is false when
// either side is not of that form, so that a caller never guesses an order.
func CompareVersions(a, b string) (order int, ok bool) {
	an, ap, aok := splitVersion(a)
	bn, bp, bok := splitVersion(b)
	if !aok || !bok {
		return 0, false
	}
	for i := range an {
		if an[i] != bn[i] {
			if an[i] < bn[i] {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case ap == bp:
		return 0, true
	case ap == "":
		return 1, true
	case bp == "":
		return -1, true
	}
	return strings.Compare(ap, bp), true
}

func splitVersion(v string) (numbers [3]uint64, pre string, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+")
	v, pre, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return numbers, "", false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return numbers, "", false
		}
		numbers[i] = n
	}
	return numbers, pre, true
}
