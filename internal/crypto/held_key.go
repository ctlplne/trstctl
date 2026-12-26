// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// Proving that a host holds the private key of a certificate it reported.
//
// A certificate is public, so reporting one proves nothing. The host signs a statement
// with the key file beside it. The signature can stand for nothing else: the signed bytes
// start with heldKeyContext, which no certificate, list or handshake starts with, RSA uses
// PSS, and ML-DSA and composite keys also take the text as their signature context.

const heldKeyContext = "trstctl.com/held-key-proof/v1"

// MaxHeldKeyCertificateBytes bounds the certificate a host sends with its proof.
const MaxHeldKeyCertificateBytes = 64 << 10

// MaxHeldKeySignatureBytes bounds the proof signature; the largest is ML-DSA-87 composite.
const MaxHeldKeySignatureBytes = 8 << 10

var (
	// ErrHeldKeyEncrypted is a key file that needs a passphrase.
	ErrHeldKeyEncrypted = errors.New("crypto: the private key file is encrypted")
	// ErrHeldKeyFile is a file that holds no single usable private key.
	ErrHeldKeyFile = errors.New("crypto: the file does not hold exactly one usable private key")
	// ErrHeldKeyProof is a signature that the certificate's key did not make over this statement.
	ErrHeldKeyProof = errors.New("crypto: the proof is not a signature of the certificate's key over this statement")
)

func heldKeyMessage(statement []byte) []byte {
	return append([]byte(heldKeyContext+"\x00"), statement...)
}

// SignHeldKeyProof signs statement with the one private key in keyFile (PEM, with or
// without certificates beside it, or DER). It returns a signature only when that key is
// the certificate's key. The caller owns and wipes keyFile.
func SignHeldKeyProof(keyFile, certDER, statement []byte) ([]byte, error) {
	der, err := onePrivateKey(keyFile)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(der)
	message := heldKeyMessage(statement)
	signature, err := signHeldKey(der, message)
	if err != nil {
		return nil, err
	}
	if err := VerifyHeldKeyProof(certDER, statement, signature); err != nil {
		return nil, err
	}
	return signature, nil
}

// onePrivateKey returns a copy of the one private key in data, as the DER of its block.
func onePrivateKey(data []byte) ([]byte, error) {
	rest, blocks := data, 0
	var key []byte
	keys := 0
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest, blocks = remaining, blocks+1
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			secret.Wipe(block.Bytes)
			continue
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || encryptedPEMBlock(block) {
			secret.Wipe(block.Bytes)
			secret.Wipe(key)
			return nil, ErrHeldKeyEncrypted
		}
		keys++
		secret.Wipe(key)
		key = block.Bytes
	}
	if blocks == 0 {
		return append([]byte(nil), data...), nil // a DER key file
	}
	if keys != 1 {
		secret.Wipe(key)
		return nil, ErrHeldKeyFile
	}
	return key, nil
}

func signHeldKey(der, message []byte) ([]byte, error) {
	key, err := parseClassicalPrivateKey(der)
	if err != nil {
		return signOpaqueHeldKey(der, message)
	}
	defer wipeStdlibKey(key)
	digest := sha256.Sum256(message)
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return rsa.SignPSS(rand.Reader, k, stdcrypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case *ecdsa.PrivateKey:
		return ecdsa.SignASN1(rand.Reader, k, digest[:])
	case ed25519.PrivateKey:
		return ed25519.Sign(k, message), nil
	}
	return nil, ErrHeldKeyFile
}

func parseClassicalPrivateKey(der []byte) (any, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	return x509.ParseECPrivateKey(der)
}

// signOpaqueHeldKey signs with the PKCS#8 keys crypto/x509 does not know: ML-DSA and the
// composites (see inspectOpaquePKCS8 for the encodings).
func signOpaqueHeldKey(der, message []byte) ([]byte, error) {
	var outer struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	rest, err := asn1.Unmarshal(der, &outer)
	defer secret.Wipe(outer.PrivateKey)
	if err != nil || len(rest) != 0 {
		return nil, ErrHeldKeyFile
	}
	if algorithm, ok := CompositeX509Algorithm(outer.Algorithm.Algorithm.String()); ok {
		return CompositeSign(algorithm, outer.PrivateKey, message, []byte(heldKeyContext))
	}
	algorithm, ok := MLDSAX509Algorithm(outer.Algorithm.Algorithm)
	if !ok {
		return nil, ErrHeldKeyFile
	}
	if _, err := mldsaPublicFromPrivate(algorithm, outer.PrivateKey); err != nil {
		return nil, ErrHeldKeyFile // also refuses a seed and an expanded key that differ
	}
	scheme, _ := mldsaScheme(algorithm)
	private, err := mldsaPrivateFromChoice(scheme, outer.PrivateKey)
	if err != nil {
		return nil, err
	}
	defer WipeBinaryPrivateKey(private)
	return scheme.Sign(private, message, &sign.SignatureOpts{Context: heldKeyContext}), nil
}

// mldsaPrivateFromChoice reads the private-key field that mldsaPublicFromPrivate accepted.
func mldsaPrivateFromChoice(scheme sign.Scheme, raw []byte) (sign.PrivateKey, error) {
	var choice asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &choice); err != nil || len(rest) != 0 {
		return nil, ErrHeldKeyFile
	}
	seed := choice.Bytes
	switch {
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString:
		return scheme.UnmarshalBinaryPrivateKey(choice.Bytes)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence:
		var both struct{ Seed, Expanded []byte }
		_, err := asn1.Unmarshal(raw, &both)
		defer secret.Wipe(both.Seed)
		defer secret.Wipe(both.Expanded)
		if err != nil {
			return nil, ErrHeldKeyFile
		}
		seed = both.Seed
	}
	if len(seed) != scheme.SeedSize() {
		return nil, ErrHeldKeyFile
	}
	_, private := scheme.DeriveKey(seed)
	return private, nil
}

// VerifyHeldKeyProof checks that the key of the certificate signed statement.
func VerifyHeldKeyProof(certDER, statement, signature []byte) error {
	if len(certDER) > MaxHeldKeyCertificateBytes || len(signature) == 0 || len(signature) > MaxHeldKeySignatureBytes {
		return ErrHeldKeyProof
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("crypto: parse the reported certificate: %w", err)
	}
	message := heldKeyMessage(statement)
	digest := sha256.Sum256(message)
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if err := ValidateUntrustedPublicKey(k); err != nil {
			return err
		}
		if rsa.VerifyPSS(k, stdcrypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return ErrHeldKeyProof
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], signature) {
			return ErrHeldKeyProof
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, message, signature) {
			return ErrHeldKeyProof
		}
	default:
		return verifyOpaqueHeldKey(certDER, message, signature)
	}
	return nil
}

func verifyOpaqueHeldKey(certDER, message, signature []byte) error {
	oidText, public, _, err := InspectOpaqueSubjectPublicKey(certDER)
	if err != nil {
		return err
	}
	if algorithm, ok := CompositeX509Algorithm(oidText); ok {
		if CompositeVerify(PublicKey{Algorithm: algorithm, DER: public}, message, []byte(heldKeyContext), signature) != nil {
			return ErrHeldKeyProof
		}
		return nil
	}
	oid, err := parseOID(oidText)
	if err != nil {
		return err
	}
	algorithm, ok := MLDSAX509Algorithm(oid)
	if !ok {
		return ErrHeldKeyProof
	}
	if err := RefuseUnvalidatedPQC(algorithm); err != nil {
		return err
	}
	scheme, _ := mldsaScheme(algorithm)
	key, err := scheme.UnmarshalBinaryPublicKey(public)
	if err != nil || !scheme.Verify(key, message, signature, &sign.SignatureOpts{Context: heldKeyContext}) {
		return ErrHeldKeyProof
	}
	return nil
}

// IssuerStanding is what the known certificates of an issuer's name say about a certificate.
type IssuerStanding int

const (
	// IssuerUnknown: none of the given certificates speaks for this certificate.
	IssuerUnknown IssuerStanding = iota
	// IssuerSigned: one of them signed it.
	IssuerSigned
	// IssuerForged: one of them has its issuer's name and key identifier, and did not sign it.
	IssuerForged
)

// StandingUnder reports whether one of the authority certificates signed certDER. Only an
// authority with the issuer's name counts, and one with another key identifier is another
// authority of the same name.
func StandingUnder(certDER []byte, authoritiesDER [][]byte) IssuerStanding {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return IssuerUnknown
	}
	standing := IssuerUnknown
	for _, raw := range authoritiesDER {
		ca, err := x509.ParseCertificate(raw)
		if err != nil || ca.Subject.String() != cert.Issuer.String() ||
			(len(ca.SubjectKeyId) > 0 && len(cert.AuthorityKeyId) > 0 && string(ca.SubjectKeyId) != string(cert.AuthorityKeyId)) {
			continue
		}
		if signedBy(cert, ca) {
			return IssuerSigned
		}
		standing = IssuerForged
	}
	return standing
}

func signedBy(cert, ca *x509.Certificate) bool {
	if pure, ok, err := purePublicKeyOfCertificate(ca); ok || err != nil {
		return err == nil && VerifyPureSignature(pure, cert.RawTBSCertificate, cert.Signature) == nil
	}
	return ca.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
