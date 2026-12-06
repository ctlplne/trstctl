// SPDX-License-Identifier: BUSL-1.1
package certinfo

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

// inspectMLDSASubject identifies an ML-DSA or composite ML-DSA public key, not
// the issuer's signature.
// RFC 9881 sections 2 and 4 require absent parameters and a byte-aligned raw
// public key of the parameter set's exact size. Unknown OIDs stay unknown.
// The label asserts no chain trust or key ownership. Encoded key length is not
// security strength: callers leave PublicKeyBits zero for these algorithms.
func inspectMLDSASubject(raw []byte) (string, error) {
	if len(raw) > 1<<20 {
		return "", errors.New("certinfo: subject public key exceeds inventory bound")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &spki)
	if err != nil || len(rest) != 0 {
		return "", errors.New("certinfo: malformed subject public key encoding")
	}
	algorithm, size := "", 0
	switch spki.Algorithm.Algorithm.String() {
	case "2.16.840.1.101.3.4.3.17":
		algorithm, size = "ML-DSA-44", 1312
	case "2.16.840.1.101.3.4.3.18":
		algorithm, size = "ML-DSA-65", 1952
	case "2.16.840.1.101.3.4.3.19":
		algorithm, size = "ML-DSA-87", 2592
	default:
		return inspectCompositeSubject(raw, spki.Algorithm, spki.PublicKey)
	}
	canonical, err := asn1.Marshal(spki)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errors.New("certinfo: ML-DSA subject public key has extra or noncanonical fields")
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return "", errors.New("certinfo: ML-DSA subject parameters must be absent")
	}
	if len(spki.PublicKey.Bytes) != size || spki.PublicKey.BitLength != size*8 {
		return "", errors.New("certinfo: ML-DSA subject public key has invalid size or padding")
	}
	return algorithm, nil
}

// compositeSubjects maps the RFC 10073 composite ML-DSA OIDs this product
// issues to their label and the exact size of the traditional part that
// follows the ML-DSA key: 65 bytes for a P-256 point, 97 for P-384, 32 for
// Ed25519. The table mirrors internal/crypto's, which this package cannot
// import.
var compositeSubjects = map[string]struct {
	label string
	size  int
}{
	"1.3.6.1.5.5.7.6.39": {"MLDSA44-Ed25519-SHA512", 1312 + 32},
	"1.3.6.1.5.5.7.6.40": {"MLDSA44-ECDSA-P256-SHA256", 1312 + 65},
	"1.3.6.1.5.5.7.6.45": {"MLDSA65-ECDSA-P256-SHA512", 1952 + 65},
	"1.3.6.1.5.5.7.6.46": {"MLDSA65-ECDSA-P384-SHA512", 1952 + 97},
	"1.3.6.1.5.5.7.6.48": {"MLDSA65-Ed25519-SHA512", 1952 + 32},
	"1.3.6.1.5.5.7.6.49": {"MLDSA87-ECDSA-P384-SHA512", 2592 + 97},
}

// inspectCompositeSubject labels an RFC 10073 composite subject key. Like the
// ML-DSA label it asserts no chain trust or key ownership; an OID outside the
// table stays unknown.
func inspectCompositeSubject(raw []byte, algorithm pkix.AlgorithmIdentifier, key asn1.BitString) (string, error) {
	known, ok := compositeSubjects[algorithm.Algorithm.String()]
	if !ok {
		return "", nil
	}
	canonical, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{algorithm, key})
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errors.New("certinfo: composite subject public key has extra or noncanonical fields")
	}
	if len(algorithm.Parameters.FullBytes) != 0 {
		return "", errors.New("certinfo: composite subject parameters must be absent")
	}
	if len(key.Bytes) != known.size || key.BitLength != known.size*8 {
		return "", errors.New("certinfo: composite subject public key has invalid size or padding")
	}
	return known.label, nil
}
