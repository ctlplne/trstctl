// SPDX-License-Identifier: BUSL-1.1

package weakkey

import (
	"crypto/rsa"
	"crypto/x509"
)

// MaxRSAModulusBits bounds an RSA key the inventory accepts for rating. The
// shared-factor audit has a lower per-key budget because its product tree
// multiplies every admitted modulus.
const MaxRSAModulusBits = 16384

// RSAModulusBitLength reports the size of an RSA public modulus without
// returning key material to a caller outside the cryptography boundary.
func RSAModulusBitLength(der []byte) (int, bool) {
	n, ok := rsaModulus(der)
	if !ok {
		return 0, false
	}
	return n.BitLen(), true
}

// RSASubjectPublicKeyInfo returns the DER SubjectPublicKeyInfo of an RSA key,
// given a DER certificate (its raw SubjectPublicKeyInfo, the bytes the
// inventory's spki_sha256 hashes) or a DER SubjectPublicKeyInfo. Another key
// type, unparseable input or a modulus over MaxRSAModulusBits gives false.
// The result is public key material, safe to report and store.
func RSASubjectPublicKeyInfo(der []byte) ([]byte, bool) {
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		k, ok := pub.(*rsa.PublicKey)
		if !ok || k.N.BitLen() > MaxRSAModulusBits {
			return nil, false
		}
		return append([]byte(nil), der...), true
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false
	}
	k, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || k.N.BitLen() > MaxRSAModulusBits {
		return nil, false
	}
	return append([]byte(nil), cert.RawSubjectPublicKeyInfo...), true
}
