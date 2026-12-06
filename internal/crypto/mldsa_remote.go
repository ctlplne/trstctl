// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// Helpers for an ML-DSA private key that lives in an HSM or a cloud KMS. The
// key never enters this process: the provider generates it, hands back the
// public key, and signs. These helpers translate between the provider's forms
// and the ones trstctl uses.

// MLDSAMuSize is the length of the FIPS 204 message representative.
const MLDSAMuSize = 64

// MLDSAParameterSet reports the FIPS 204 parameter set number of an ML-DSA
// algorithm label: 44, 65 or 87.
func MLDSAParameterSet(alg Algorithm) (int, bool) {
	switch alg {
	case Algorithm("ML-DSA-44"):
		return 44, true
	case Algorithm("ML-DSA-65"):
		return 65, true
	case Algorithm("ML-DSA-87"):
		return 87, true
	default:
		return 0, false
	}
}

// CheckMLDSAPublicKey reports whether pub is an ML-DSA key of the right length
// for its parameter set that the scheme accepts.
func CheckMLDSAPublicKey(pub PublicKey) error {
	scheme, ok := mldsaScheme(pub.Algorithm)
	if !ok {
		return fmt.Errorf("crypto: %s is not an ML-DSA algorithm", pub.Algorithm)
	}
	if len(pub.DER) != scheme.PublicKeySize() {
		return fmt.Errorf("crypto: %s public key is %d bytes, want %d", pub.Algorithm, len(pub.DER), scheme.PublicKeySize())
	}
	if _, err := scheme.UnmarshalBinaryPublicKey(pub.DER); err != nil {
		return fmt.Errorf("crypto: parse %s public key: %w", pub.Algorithm, err)
	}
	return nil
}

// MLDSAPublicKeyFromSPKI reads an RFC 9881 SubjectPublicKeyInfo, the form a
// cloud KMS returns, into trstctl's ML-DSA public key (the FIPS 204 bytes). The
// key must be of the wanted parameter set: a provider that answers with another
// key type is refused.
func MLDSAPublicKeyFromSPKI(der []byte, want Algorithm) (PublicKey, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 {
		return PublicKey{}, errors.New("crypto: the ML-DSA public key is not a SubjectPublicKeyInfo")
	}
	alg, ok := MLDSAX509Algorithm(spki.Algorithm.Algorithm)
	if !ok {
		return PublicKey{}, fmt.Errorf("crypto: public key algorithm %s is not ML-DSA", spki.Algorithm.Algorithm)
	}
	if alg != want {
		return PublicKey{}, fmt.Errorf("crypto: the provider returned a %s key, not %s", alg, want)
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 || spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return PublicKey{}, errors.New("crypto: the ML-DSA SubjectPublicKeyInfo is malformed")
	}
	pub := PublicKey{Algorithm: alg, DER: append([]byte(nil), spki.PublicKey.Bytes...)}
	if err := CheckMLDSAPublicKey(pub); err != nil {
		return PublicKey{}, err
	}
	return pub, nil
}

// MLDSAExternalMu computes the FIPS 204 message representative mu for a pure
// ML-DSA signature with an empty context:
//
//	tr = SHAKE256(publicKey, 64)
//	mu = SHAKE256(tr || 0x00 || 0x00 || message, 64)
//
// A provider that signs "external mu" takes these 64 bytes in place of the
// message and returns the same signature it would for the message itself, so a
// message of any size can be signed by a service that caps request size. mu is
// bound to the public key: it is useless for any other key.
func MLDSAExternalMu(pub PublicKey, message []byte) ([]byte, error) {
	if err := CheckMLDSAPublicKey(pub); err != nil {
		return nil, err
	}
	tr := make([]byte, 64)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(pub.DER)
	_, _ = h.Read(tr)
	mu := make([]byte, MLDSAMuSize)
	h = sha3.NewSHAKE256()
	_, _ = h.Write(tr)
	_, _ = h.Write([]byte{0x00, 0x00}) // pure ML-DSA, zero-length context
	_, _ = h.Write(message)
	_, _ = h.Read(mu)
	return mu, nil
}
