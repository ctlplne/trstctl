// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"trstctl.com/trstctl/internal/crypto/secret"
)

var errOpaquePKCS8 = errors.New("crypto: not a PKCS#8 private key of a known algorithm")

// inspectOpaquePKCS8 reads the PKCS#8 keys that crypto/x509 does not know: ML-DSA in each
// form of RFC 9881 (the seed, the expanded key, or both) and the composite of an ML-DSA
// key with a traditional one (RFC 10073).
func inspectOpaquePKCS8(der []byte, format string) (PrivateKeyInfo, error) {
	var outer struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	rest, err := asn1.Unmarshal(der, &outer)
	defer secret.Wipe(outer.PrivateKey)
	if err != nil || len(rest) != 0 || len(outer.Algorithm.Parameters.FullBytes) != 0 {
		return PrivateKeyInfo{}, errOpaquePKCS8
	}
	oid := outer.Algorithm.Algorithm
	var public []byte
	algorithm, known := MLDSAX509Algorithm(oid)
	if known {
		public, err = mldsaPublicFromPrivate(algorithm, outer.PrivateKey)
	} else if algorithm, known = CompositeX509Algorithm(oid.String()); known {
		public, err = CompositePublicFromPrivate(algorithm, outer.PrivateKey)
	}
	if !known || err != nil {
		return PrivateKeyInfo{}, errOpaquePKCS8
	}
	spki, err := MarshalOpaqueSubjectPublicKeyInfo(oid.String(), public)
	if err != nil {
		return PrivateKeyInfo{}, err
	}
	return PrivateKeyInfo{Format: format, Algorithm: algorithm, FingerprintSHA256: SHA256Hex(spki), FingerprintBasis: "public-spki-sha256"}, nil
}

// mldsaPublicFromPrivate derives the public key from the private-key field of an ML-DSA
// PKCS#8 value, a choice of the seed under the context tag 0, the expanded key as an octet
// string, or a sequence of the two, which then have to belong together.
func mldsaPublicFromPrivate(algorithm Algorithm, raw []byte) ([]byte, error) {
	var choice asn1.RawValue // its bytes are those of raw, not a copy
	if rest, err := asn1.Unmarshal(raw, &choice); err != nil || len(rest) != 0 {
		return nil, errOpaquePKCS8
	}
	switch {
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == 0 && !choice.IsCompound:
		return mldsaPublicFromSeed(algorithm, choice.Bytes)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString && !choice.IsCompound:
		return mldsaPublicFromExpanded(algorithm, choice.Bytes)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence:
		var both struct{ Seed, Expanded []byte }
		rest, err := asn1.Unmarshal(raw, &both)
		defer secret.Wipe(both.Seed)
		defer secret.Wipe(both.Expanded)
		if err != nil || len(rest) != 0 {
			return nil, errOpaquePKCS8
		}
		fromSeed, err := mldsaPublicFromSeed(algorithm, both.Seed)
		if err != nil {
			return nil, err
		}
		fromExpanded, err := mldsaPublicFromExpanded(algorithm, both.Expanded)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(fromSeed, fromExpanded) {
			return nil, errors.New("crypto: the seed and the expanded ML-DSA key differ")
		}
		return fromSeed, nil
	}
	return nil, errOpaquePKCS8
}

func mldsaPublicFromExpanded(algorithm Algorithm, expanded []byte) ([]byte, error) {
	scheme, ok := mldsaScheme(algorithm)
	if !ok {
		return nil, errOpaquePKCS8
	}
	private, err := scheme.UnmarshalBinaryPrivateKey(expanded)
	if err != nil {
		return nil, errOpaquePKCS8
	}
	defer WipeBinaryPrivateKey(private)
	public, ok := private.Public().(interface{ MarshalBinary() ([]byte, error) })
	if !ok {
		return nil, errOpaquePKCS8
	}
	return public.MarshalBinary()
}
