// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// Composite ML-DSA (RFC 10073) is one key and one signature made of two parts:
// an ML-DSA part and a traditional part (ECDSA or Ed25519). A signature
// verifies only when both parts verify, so it stays sound while either
// algorithm does. The key and the signature are plain concatenations, ML-DSA
// part first, carried under one algorithm OID with absent parameters.
const (
	CompositeMLDSA44ECDSAP256 Algorithm = "MLDSA44-ECDSA-P256-SHA256"
	CompositeMLDSA44Ed25519   Algorithm = "MLDSA44-Ed25519-SHA512"
	CompositeMLDSA65ECDSAP256 Algorithm = "MLDSA65-ECDSA-P256-SHA512"
	CompositeMLDSA65ECDSAP384 Algorithm = "MLDSA65-ECDSA-P384-SHA512"
	CompositeMLDSA65Ed25519   Algorithm = "MLDSA65-Ed25519-SHA512"
	CompositeMLDSA87ECDSAP384 Algorithm = "MLDSA87-ECDSA-P384-SHA512"

	// CompositeDefault is the RFC 10073 section 10.4 default profile.
	CompositeDefault = CompositeMLDSA65ECDSAP256

	// compositePrefix starts every message representative (RFC 10073 section 2.2).
	compositePrefix = "CompositeAlgorithmSignatures2025"

	compositeSeedSize = 32
)

type compositeTraditional int

const (
	compositeECDSAP256 compositeTraditional = iota + 1
	compositeECDSAP384
	compositeEd25519
)

type compositeParams struct {
	algorithm Algorithm
	oid       asn1.ObjectIdentifier
	label     string
	mldsa     Algorithm
	trad      compositeTraditional
	// prehash512 selects SHA-512 as the pre-hash of the message; SHA-256 otherwise.
	prehash512 bool
	mldsaPub   int
	mldsaSig   int
}

var compositeTable = []compositeParams{
	{CompositeMLDSA44Ed25519, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39}, "COMPSIG-MLDSA44-Ed25519-SHA512", "ML-DSA-44", compositeEd25519, true, mldsa44.PublicKeySize, mldsa44.SignatureSize},
	{CompositeMLDSA44ECDSAP256, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}, "COMPSIG-MLDSA44-ECDSA-P256-SHA256", "ML-DSA-44", compositeECDSAP256, false, mldsa44.PublicKeySize, mldsa44.SignatureSize},
	{CompositeMLDSA65ECDSAP256, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}, "COMPSIG-MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65", compositeECDSAP256, true, mldsa65.PublicKeySize, mldsa65.SignatureSize},
	{CompositeMLDSA65ECDSAP384, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46}, "COMPSIG-MLDSA65-ECDSA-P384-SHA512", "ML-DSA-65", compositeECDSAP384, true, mldsa65.PublicKeySize, mldsa65.SignatureSize},
	{CompositeMLDSA65Ed25519, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}, "COMPSIG-MLDSA65-Ed25519-SHA512", "ML-DSA-65", compositeEd25519, true, mldsa65.PublicKeySize, mldsa65.SignatureSize},
	{CompositeMLDSA87ECDSAP384, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 49}, "COMPSIG-MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", compositeECDSAP384, true, mldsa87.PublicKeySize, mldsa87.SignatureSize},
}

func compositeFor(algorithm Algorithm) (compositeParams, bool) {
	for _, p := range compositeTable {
		if p.algorithm == algorithm {
			return p, true
		}
	}
	return compositeParams{}, false
}

// CompositeAlgorithms lists the composite algorithms this build implements.
func CompositeAlgorithms() []Algorithm {
	out := make([]Algorithm, 0, len(compositeTable))
	for _, p := range compositeTable {
		out = append(out, p.algorithm)
	}
	return out
}

// IsComposite reports whether algorithm is a composite ML-DSA algorithm.
func IsComposite(algorithm Algorithm) bool {
	_, ok := compositeFor(algorithm)
	return ok
}

// CompositeX509OID returns the algorithm's RFC 10073 OID in dotted form.
func CompositeX509OID(algorithm Algorithm) (string, bool) {
	p, ok := compositeFor(algorithm)
	if !ok {
		return "", false
	}
	return p.oid.String(), true
}

// CompositeX509Algorithm names the composite algorithm an OID denotes.
func CompositeX509Algorithm(oid string) (Algorithm, bool) {
	for _, p := range compositeTable {
		if p.oid.String() == oid {
			return p.algorithm, true
		}
	}
	return "", false
}

// CompositeComponents names the two parts of a composite algorithm.
func CompositeComponents(algorithm Algorithm) (mldsa, traditional Algorithm, ok bool) {
	p, ok := compositeFor(algorithm)
	if !ok {
		return "", "", false
	}
	switch p.trad {
	case compositeECDSAP256:
		return p.mldsa, ECDSAP256, true
	case compositeECDSAP384:
		return p.mldsa, ECDSAP384, true
	default:
		return p.mldsa, Ed25519, true
	}
}

func (p compositeParams) curve() elliptic.Curve {
	if p.trad == compositeECDSAP384 {
		return elliptic.P384()
	}
	return elliptic.P256()
}

func (p compositeParams) curveOID() asn1.ObjectIdentifier {
	if p.trad == compositeECDSAP384 {
		return asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	}
	return asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
}

// representative builds M' = Prefix || Label || len(ctx) || ctx || PH(M).
func (p compositeParams) representative(message, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("crypto: a composite signature context is at most 255 bytes")
	}
	out := make([]byte, 0, len(compositePrefix)+len(p.label)+1+len(ctx)+sha512.Size)
	out = append(out, compositePrefix...)
	out = append(out, p.label...)
	out = append(out, byte(len(ctx))) // #nosec G115 -- len(ctx) was checked to be at most 255 just above (CWE-190)
	out = append(out, ctx...)
	if p.prehash512 {
		sum := sha512.Sum512(message)
		return append(out, sum[:]...), nil
	}
	sum := sha256.Sum256(message)
	return append(out, sum[:]...), nil
}

// tradDigest is the hash the ECDSA part applies to M'.
func (p compositeParams) tradDigest(representative []byte) []byte {
	if p.trad == compositeECDSAP384 {
		sum := sha512.Sum384(representative)
		return sum[:]
	}
	sum := sha256.Sum256(representative)
	return sum[:]
}

// compositeECPrivateKey is RFC 5915 ECPrivateKey with the curve named and the
// public key left out, the form RFC 10073 section 4 fixes.
type compositeECPrivateKey struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

func mldsaSignWithContext(algorithm Algorithm, seed, message, ctx []byte) ([]byte, error) {
	if len(seed) != compositeSeedSize {
		return nil, errors.New("crypto: an ML-DSA seed is 32 bytes")
	}
	var fixed [compositeSeedSize]byte
	copy(fixed[:], seed)
	defer secret.Wipe(fixed[:])
	switch algorithm {
	case "ML-DSA-44":
		_, sk := mldsa44.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		sig := make([]byte, mldsa44.SignatureSize)
		return sig, mldsa44.SignTo(sk, message, ctx, true, sig)
	case "ML-DSA-65":
		_, sk := mldsa65.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		sig := make([]byte, mldsa65.SignatureSize)
		return sig, mldsa65.SignTo(sk, message, ctx, true, sig)
	case "ML-DSA-87":
		_, sk := mldsa87.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		sig := make([]byte, mldsa87.SignatureSize)
		return sig, mldsa87.SignTo(sk, message, ctx, true, sig)
	default:
		return nil, fmt.Errorf("crypto: %s is not an ML-DSA parameter set", algorithm)
	}
}

func mldsaPublicFromSeed(algorithm Algorithm, seed []byte) ([]byte, error) {
	if len(seed) != compositeSeedSize {
		return nil, errors.New("crypto: an ML-DSA seed is 32 bytes")
	}
	var fixed [compositeSeedSize]byte
	copy(fixed[:], seed)
	defer secret.Wipe(fixed[:])
	switch algorithm {
	case "ML-DSA-44":
		pk, sk := mldsa44.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		return pk.MarshalBinary()
	case "ML-DSA-65":
		pk, sk := mldsa65.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		return pk.MarshalBinary()
	case "ML-DSA-87":
		pk, sk := mldsa87.NewKeyFromSeed(&fixed)
		defer WipeBinaryPrivateKey(sk)
		return pk.MarshalBinary()
	default:
		return nil, fmt.Errorf("crypto: %s is not an ML-DSA parameter set", algorithm)
	}
}

func mldsaVerifyWithContext(algorithm Algorithm, public, message, ctx, signature []byte) bool {
	switch algorithm {
	case "ML-DSA-44":
		var pk mldsa44.PublicKey
		return pk.UnmarshalBinary(public) == nil && mldsa44.Verify(&pk, message, ctx, signature)
	case "ML-DSA-65":
		var pk mldsa65.PublicKey
		return pk.UnmarshalBinary(public) == nil && mldsa65.Verify(&pk, message, ctx, signature)
	case "ML-DSA-87":
		var pk mldsa87.PublicKey
		return pk.UnmarshalBinary(public) == nil && mldsa87.Verify(&pk, message, ctx, signature)
	default:
		return false
	}
}

// GenerateCompositeKey creates a composite key. Both parts are freshly
// generated, as RFC 10073 section 3.1 requires: neither part is ever a key that
// exists on its own. private is "mldsaSeed || tradSK" and public is
// "mldsaPK || tradPK"; the caller owns private and wipes it once it is in
// locked memory.
func GenerateCompositeKey(algorithm Algorithm) (private, public []byte, err error) {
	p, ok := compositeFor(algorithm)
	if !ok {
		return nil, nil, fmt.Errorf("crypto: %s is not a composite algorithm", algorithm)
	}
	if err := RefuseUnvalidatedPQC(algorithm); err != nil {
		return nil, nil, err
	}
	seed, err := RandomBytes(compositeSeedSize)
	if err != nil {
		return nil, nil, err
	}
	defer secret.Wipe(seed)
	var trad []byte
	switch p.trad {
	case compositeEd25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		trad = append([]byte(nil), key.Seed()...)
		secret.Wipe(key)
	default:
		key, err := ecdsa.GenerateKey(p.curve(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		scalar, err := key.Bytes()
		if err != nil {
			return nil, nil, err
		}
		trad, err = asn1.Marshal(compositeECPrivateKey{Version: 1, PrivateKey: scalar, Curve: p.curveOID()})
		secret.Wipe(scalar)
		if err != nil {
			return nil, nil, err
		}
	}
	defer secret.Wipe(trad)
	private = append(append(make([]byte, 0, len(seed)+len(trad)), seed...), trad...)
	public, err = CompositePublicFromPrivate(algorithm, private)
	if err != nil {
		secret.Wipe(private)
		return nil, nil, err
	}
	return private, public, nil
}

// compositeTraditionalKey parses the traditional part of a private key.
func (p compositeParams) traditionalKey(trad []byte) (ec *ecdsa.PrivateKey, ed ed25519.PrivateKey, err error) {
	if p.trad == compositeEd25519 {
		if len(trad) != ed25519.SeedSize {
			return nil, nil, errors.New("crypto: malformed composite private key")
		}
		return nil, ed25519.NewKeyFromSeed(trad), nil
	}
	var parsed compositeECPrivateKey
	if rest, err := asn1.Unmarshal(trad, &parsed); err != nil || len(rest) != 0 || parsed.Version != 1 || !parsed.Curve.Equal(p.curveOID()) {
		return nil, nil, errors.New("crypto: malformed composite private key")
	}
	key, err := x509.ParseECPrivateKey(trad)
	if err != nil || key.Curve != p.curve() {
		return nil, nil, errors.New("crypto: malformed composite private key")
	}
	return key, nil, nil
}

// CompositePublicFromPrivate derives "mldsaPK || tradPK" from a private key.
func CompositePublicFromPrivate(algorithm Algorithm, private []byte) ([]byte, error) {
	p, ok := compositeFor(algorithm)
	if !ok {
		return nil, fmt.Errorf("crypto: %s is not a composite algorithm", algorithm)
	}
	if len(private) <= compositeSeedSize {
		return nil, errors.New("crypto: malformed composite private key")
	}
	mldsaPub, err := mldsaPublicFromSeed(p.mldsa, private[:compositeSeedSize])
	if err != nil {
		return nil, err
	}
	ec, ed, err := p.traditionalKey(private[compositeSeedSize:])
	if err != nil {
		return nil, err
	}
	if ed != nil {
		defer secret.Wipe(ed)
		return append(mldsaPub, ed.Public().(ed25519.PublicKey)...), nil
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return append(mldsaPub, point...), nil
}

// CompositeSign signs message under a composite private key. ctx is the
// application context, empty for X.509.
func CompositeSign(algorithm Algorithm, private, message, ctx []byte) ([]byte, error) {
	p, ok := compositeFor(algorithm)
	if !ok {
		return nil, fmt.Errorf("crypto: %s is not a composite algorithm", algorithm)
	}
	if err := RefuseUnvalidatedPQC(algorithm); err != nil {
		return nil, err
	}
	if len(private) <= compositeSeedSize {
		return nil, errors.New("crypto: malformed composite private key")
	}
	representative, err := p.representative(message, ctx)
	if err != nil {
		return nil, err
	}
	mldsaSig, err := mldsaSignWithContext(p.mldsa, private[:compositeSeedSize], representative, []byte(p.label))
	if err != nil {
		return nil, fmt.Errorf("crypto: composite ML-DSA part: %w", err)
	}
	ec, ed, err := p.traditionalKey(private[compositeSeedSize:])
	if err != nil {
		return nil, err
	}
	var tradSig []byte
	if ed != nil {
		tradSig = ed25519.Sign(ed, representative)
		secret.Wipe(ed)
	} else {
		tradSig, err = ecdsa.SignASN1(rand.Reader, ec, p.tradDigest(representative))
		if err != nil {
			return nil, fmt.Errorf("crypto: composite ECDSA part: %w", err)
		}
	}
	return append(mldsaSig, tradSig...), nil
}

// CompositeVerify verifies a composite signature: both parts must verify.
func CompositeVerify(pub PublicKey, message, ctx, signature []byte) error {
	p, ok := compositeFor(pub.Algorithm)
	if !ok {
		return fmt.Errorf("crypto: %s is not a composite algorithm", pub.Algorithm)
	}
	if err := RefuseUnvalidatedPQC(pub.Algorithm); err != nil {
		return err
	}
	invalid := errors.New("crypto: composite signature verification failed")
	if len(pub.DER) <= p.mldsaPub || len(signature) <= p.mldsaSig {
		return invalid
	}
	representative, err := p.representative(message, ctx)
	if err != nil {
		return err
	}
	mldsaPub, tradPub := pub.DER[:p.mldsaPub], pub.DER[p.mldsaPub:]
	mldsaSig, tradSig := signature[:p.mldsaSig], signature[p.mldsaSig:]
	mldsaOK := mldsaVerifyWithContext(p.mldsa, mldsaPub, representative, []byte(p.label), mldsaSig)
	tradOK := false
	if p.trad == compositeEd25519 {
		tradOK = len(tradPub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(tradPub), representative, tradSig)
	} else if key, err := ecdsa.ParseUncompressedPublicKey(p.curve(), tradPub); err == nil {
		tradOK = ecdsa.VerifyASN1(key, p.tradDigest(representative), tradSig) && canonicalECDSASignature(tradSig)
	}
	if !mldsaOK || !tradOK {
		return invalid
	}
	return nil
}

// canonicalECDSASignature reports whether sig is one DER Ecdsa-Sig-Value with
// nothing after it, so a signature has one encoding.
func canonicalECDSASignature(sig []byte) bool {
	var parsed struct{ R, S asn1.RawValue }
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 {
		return false
	}
	again, err := asn1.Marshal(parsed)
	return err == nil && bytes.Equal(again, sig)
}

// CheckCompositePublicKey reports whether public is a well-formed composite
// public key: an ML-DSA key of the right size followed by a valid traditional
// key.
func CheckCompositePublicKey(pub PublicKey) error {
	p, ok := compositeFor(pub.Algorithm)
	if !ok {
		return fmt.Errorf("crypto: %s is not a composite algorithm", pub.Algorithm)
	}
	if len(pub.DER) <= p.mldsaPub {
		return fmt.Errorf("crypto: malformed %s public key", pub.Algorithm)
	}
	tradPub := pub.DER[p.mldsaPub:]
	if p.trad == compositeEd25519 {
		if len(tradPub) != ed25519.PublicKeySize {
			return fmt.Errorf("crypto: malformed %s public key", pub.Algorithm)
		}
		return nil
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(p.curve(), tradPub); err != nil {
		return fmt.Errorf("crypto: malformed %s public key", pub.Algorithm)
	}
	return nil
}

// CompositeSubjectPublicKeyInfo encodes a composite public key as its RFC
// 10073 SubjectPublicKeyInfo: the composite OID, absent parameters, raw key.
func CompositeSubjectPublicKeyInfo(pub PublicKey) ([]byte, error) {
	if err := CheckCompositePublicKey(pub); err != nil {
		return nil, err
	}
	oid, _ := CompositeX509OID(pub.Algorithm)
	return MarshalOpaqueSubjectPublicKeyInfo(oid, pub.DER)
}

// CompositePKCS8 wraps a composite private key ("mldsaSeed || tradSK") as RFC
// 10073 section 5.2 PKCS#8. The result is secret; the caller wipes it.
func CompositePKCS8(algorithm Algorithm, private []byte) ([]byte, error) {
	oid, ok := CompositeX509OID(algorithm)
	if !ok {
		return nil, fmt.Errorf("crypto: %s is not a composite algorithm", algorithm)
	}
	if _, err := CompositePublicFromPrivate(algorithm, private); err != nil {
		return nil, err
	}
	return MarshalOpaquePKCS8(oid, private)
}

// InspectOpaqueSubjectPublicKey returns the subject key of a certificate as its
// algorithm OID, raw key bytes and raw algorithm parameters, for key types
// crypto/x509 does not model.
func InspectOpaqueSubjectPublicKey(certDER []byte) (algorithmOID string, publicKey, parametersDER []byte, err error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", nil, nil, fmt.Errorf("crypto: parse certificate: %w", err)
	}
	var spki opaquePublicKeyInfo
	if rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return "", nil, nil, errors.New("crypto: malformed SubjectPublicKeyInfo")
	}
	if spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return "", nil, nil, errors.New("crypto: the subject key is not octet-aligned")
	}
	return spki.Algorithm.Algorithm.String(), spki.PublicKey.Bytes, spki.Algorithm.Parameters.FullBytes, nil
}
