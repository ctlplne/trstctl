// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto/weakkey"
)

// ErrWeakKey marks the refusal of a key that fails one of the structural
// weak-key checks RefuseWeakKey runs (small factor, close primes, ROCA, an
// operator blocklist hit, a small EC scalar, a bad RSA exponent).
// errors.Is(err, ErrWeakKey) holds for every such refusal.
var ErrWeakKey = errors.New("crypto: weak key")

// ErrCompromisedKey marks the refusal of a subject key the tenant has recorded
// as compromised (a key-compromise flow, or a revocation with reason
// keyCompromise): CA/B BR 6.1.1.3, condition 4.
var ErrCompromisedKey = errors.New("crypto: key recorded as compromised")

// WeakKeyError names the structural checks a key failed (the
// internal/crypto/weakkey check codes) and why.
type WeakKeyError struct {
	Checks  []string
	Reasons string
}

func (e *WeakKeyError) Error() string {
	return "crypto: refusing a weak key (" + strings.Join(e.Checks, ", ") + "): " + e.Reasons
}

// Is makes errors.Is(err, ErrWeakKey) hold.
func (e *WeakKeyError) Is(target error) bool { return target == ErrWeakKey }

// RefusedSubjectKey reports whether err refuses a subject key as weak or as
// recorded compromised, so a front door can answer with its own bad-request
// shape rather than a server error.
func RefusedSubjectKey(err error) bool {
	return errors.Is(err, ErrWeakKey) || errors.Is(err, ErrCompromisedKey) || errors.Is(err, ErrUnsupportedSubjectKey)
}

// ErrUnsupportedSubjectKey marks a request whose key is of a type this server
// does not issue for, such as a curve it does not support.
var ErrUnsupportedSubjectKey = errors.New("crypto: unsupported subject key type")

// UnsupportedKeyError says which key type of a request is not supported.
type UnsupportedKeyError struct{ Detail string }

func (e *UnsupportedKeyError) Error() string { return e.Detail }

// Is makes errors.Is(err, ErrUnsupportedSubjectKey) hold.
func (e *UnsupportedKeyError) Is(target error) bool { return target == ErrUnsupportedSubjectKey }

// CSRKeyRefusal returns the refusal of a request that did not parse because its
// key type is unsupported, or nil when the request is malformed in another way.
func CSRKeyRefusal(csrDER []byte) error {
	if detail := UnsupportedCSRKeyDetail(csrDER); detail != "" {
		return &UnsupportedKeyError{Detail: detail}
	}
	return nil
}

// SubjectKeyRefusalDetail renders a subject-key refusal as one sentence
// naming the failed check, or "" when err is no such refusal.
func SubjectKeyRefusalDetail(err error) string {
	var weak *WeakKeyError
	var unsupported *UnsupportedKeyError
	switch {
	case errors.As(err, &unsupported):
		return unsupported.Detail
	case errors.As(err, &weak):
		return "the subject key fails the weak-key check " + strings.Join(weak.Checks, ", ") + ": " + weak.Reasons
	case errors.Is(err, ErrCompromisedKey):
		return "the subject key is recorded as compromised in this tenant (CA/B BR 6.1.1.3); generate a new key"
	default:
		return ""
	}
}

var (
	oidSubjectKeyRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSubjectKeyEC  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// RefuseWeakSubjectKey refuses to certify a subject public key (a CSR's, an
// SVID's, an agent's) that fails a structural weak-key check, naming the
// check (owner decision, batch 11). Only RSA and EC keys have structural
// checks; Ed25519 and post-quantum keys pass. Size and algorithm floors are
// not checked here: they stay with each profile's key policy.
func RefuseWeakSubjectKey(spkiDER []byte) error {
	var spki opaquePublicKeyInfo
	rest, err := asn1.Unmarshal(spkiDER, &spki)
	if err != nil || len(rest) != 0 {
		return errors.New("crypto: subject public key does not parse")
	}
	if !spki.Algorithm.Algorithm.Equal(oidSubjectKeyRSA) && !spki.Algorithm.Algorithm.Equal(oidSubjectKeyEC) {
		return nil
	}
	if err := RefuseWeakKey(PublicKey{DER: spkiDER}); err != nil {
		return fmt.Errorf("subject key: %w", err)
	}
	return nil
}

// refuseSubjectKeyBelowFloor refuses an RSA or EC subject key under the size
// floor, so every signing path has one even when no certificate profile is
// bound (C0460). The floor is RSA 2048 and a 256-bit curve unless the bound
// profile names its own (an explicit lower RSA floor is the owner-approved,
// posture-flagged exception). A profile can only raise the effective floor
// for a key class it names; it never needs this check to be skipped.
func refuseSubjectKeyBelowFloor(spkiDER []byte, prof LeafProfile) error {
	var spki opaquePublicKeyInfo
	if rest, err := asn1.Unmarshal(spkiDER, &spki); err != nil || len(rest) != 0 {
		return nil // RefuseWeakSubjectKey reports the parse failure
	}
	isRSA := spki.Algorithm.Algorithm.Equal(oidSubjectKeyRSA)
	if !isRSA && !spki.Algorithm.Algorithm.Equal(oidSubjectKeyEC) {
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return nil
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		floor := weakkey.MinimumRSABits
		if prof.MinRSABits > 0 {
			floor = prof.MinRSABits
		}
		if bits := k.N.BitLen(); bits < floor {
			return &WeakKeyError{Checks: []string{weakkey.CheckKeySize}, Reasons: fmt.Sprintf("RSA-%d is below the %d-bit minimum", bits, floor)}
		}
	case *ecdsa.PublicKey:
		floor := weakkey.MinimumECBits
		if prof.MinECBits > 0 {
			floor = prof.MinECBits
		}
		if bits := k.Curve.Params().BitSize; bits < floor {
			return &WeakKeyError{Checks: []string{weakkey.CheckKeySize}, Reasons: fmt.Sprintf("a %d-bit curve is below the %d-bit minimum", bits, floor)}
		}
	}
	return nil
}

// subjectKeyRefusal is a leaf-profile rejection of the subject key itself:
// IsLeafProfileViolation holds, so issuers already map it to a deny, and so
// do errors.Is(err, ErrWeakKey) or errors.Is(err, ErrCompromisedKey).
type subjectKeyRefusal struct {
	*leafProfileError
	cause error
}

func (e *subjectKeyRefusal) Unwrap() []error { return []error{e.leafProfileError, e.cause} }

func newSubjectKeyRefusal(cause error) error {
	return &subjectKeyRefusal{leafProfileError: &leafProfileError{msg: cause.Error()}, cause: cause}
}

// namedCurveOIDs are curves a request may name that this server does not issue for.
var namedCurveOIDs = map[string]string{
	"1.2.840.10045.3.1.1":   "P-192",
	"1.3.132.0.33":          "P-224",
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

// UnsupportedCSRKeyDetail names the key type of a request that failed to parse
// because its public key is of a type this server does not issue for, such as
// "the key type P-192 is not supported". It returns "" when the request is
// malformed in another way.
func UnsupportedCSRKeyDetail(csrDER []byte) string {
	var request struct {
		TBS struct {
			Raw     asn1.RawContent
			Version int
			Subject asn1.RawValue
			PKInfo  opaquePublicKeyInfo
		}
	}
	if _, err := asn1.Unmarshal(csrDER, &request); err != nil {
		return ""
	}
	algorithm := request.TBS.PKInfo.Algorithm
	if algorithm.Algorithm.Equal(oidSubjectKeyEC) {
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(algorithm.Parameters.FullBytes, &curve); err != nil {
			return ""
		}
		name, known := namedCurveOIDs[curve.String()]
		if !known {
			name = "curve " + curve.String()
		}
		switch name {
		case "P-256", "P-384", "P-521":
			return ""
		}
		return "the key type " + name + " is not supported"
	}
	return ""
}
