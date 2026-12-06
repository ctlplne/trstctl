// SPDX-License-Identifier: BUSL-1.1

package pqc

import (
	"errors"
	"fmt"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Composite ML-DSA (RFC 10073) is the hybrid certificate key type: one subject
// key and one signature, each an ML-DSA part joined to an ECDSA or Ed25519
// part, and valid only when both parts verify. It is the default hybrid form.
// The earlier form, a classical key with the ML-DSA key in a private
// extension (hybrid_x509.go), stays served as an alias until 1.0.
const (
	CompositeMLDSA44ECDSAP256 = boundarycrypto.CompositeMLDSA44ECDSAP256
	CompositeMLDSA44Ed25519   = boundarycrypto.CompositeMLDSA44Ed25519
	CompositeMLDSA65ECDSAP256 = boundarycrypto.CompositeMLDSA65ECDSAP256
	CompositeMLDSA65ECDSAP384 = boundarycrypto.CompositeMLDSA65ECDSAP384
	CompositeMLDSA65Ed25519   = boundarycrypto.CompositeMLDSA65Ed25519
	CompositeMLDSA87ECDSAP384 = boundarycrypto.CompositeMLDSA87ECDSAP384

	// DefaultHybrid is the hybrid key type a caller gets when it asks for
	// "hybrid" without naming one.
	DefaultHybrid = boundarycrypto.CompositeDefault
)

const destroyedCompositeKeyMsg = "pqc: composite key is destroyed"

// CompositeSigner is a composite private key held in locked memory as
// "mldsaSeed || tradSK". Both parts were generated together and neither exists
// as a key on its own (RFC 10073 section 3.1).
type CompositeSigner struct {
	algorithm boundarycrypto.Algorithm
	public    boundarycrypto.PublicKey
	priv      *secret.Buffer
}

// GenerateCompositeKey creates a fresh composite key.
func GenerateCompositeKey(algorithm boundarycrypto.Algorithm) (*CompositeSigner, error) {
	private, public, err := boundarycrypto.GenerateCompositeKey(algorithm)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(private)
	buf, err := secret.NewFrom(private)
	if err != nil {
		return nil, err
	}
	return &CompositeSigner{
		algorithm: algorithm,
		public:    boundarycrypto.PublicKey{Algorithm: algorithm, DER: public},
		priv:      buf,
	}, nil
}

// NewCompositeSignerFromPrivateKey loads a composite key from the bytes
// PrivateKeyBytes returned. The bytes are copied into locked memory; the caller
// keeps ownership of privateKey and wipes it after loading.
func NewCompositeSignerFromPrivateKey(algorithm boundarycrypto.Algorithm, privateKey []byte) (*CompositeSigner, error) {
	if err := boundarycrypto.RefuseUnvalidatedPQC(algorithm); err != nil {
		return nil, err
	}
	public, err := boundarycrypto.CompositePublicFromPrivate(algorithm, privateKey)
	if err != nil {
		return nil, err
	}
	buf, err := secret.NewFrom(privateKey)
	if err != nil {
		return nil, err
	}
	return &CompositeSigner{
		algorithm: algorithm,
		public:    boundarycrypto.PublicKey{Algorithm: algorithm, DER: public},
		priv:      buf,
	}, nil
}

// Algorithm reports the key's algorithm.
func (s *CompositeSigner) Algorithm() boundarycrypto.Algorithm { return s.algorithm }

// Public returns the composite public key, "mldsaPK || tradPK".
func (s *CompositeSigner) Public() boundarycrypto.PublicKey { return s.public }

// Sign signs message with both parts and an empty context, the form X.509
// uses. The signing runs inside the locked buffer's borrow, so a concurrent
// Destroy waits for it (AN-8).
func (s *CompositeSigner) Sign(message []byte, _ boundarycrypto.SignOptions) ([]byte, error) {
	var signature []byte
	if err := s.priv.Use(func(sk []byte) error {
		out, err := boundarycrypto.CompositeSign(s.algorithm, sk, message, nil)
		signature = out
		return err
	}); err != nil {
		return nil, destroyedKeyError(err, destroyedCompositeKeyMsg)
	}
	return signature, nil
}

// PrivateKeyBytes returns a copy of "mldsaSeed || tradSK" for sealed
// persistence. The copy is unprotected memory; the caller wipes it.
func (s *CompositeSigner) PrivateKeyBytes() ([]byte, error) {
	var out []byte
	if err := s.priv.Use(func(sk []byte) error {
		out = append([]byte(nil), sk...)
		return nil
	}); err != nil {
		return nil, destroyedKeyError(err, destroyedCompositeKeyMsg)
	}
	return out, nil
}

// PKCS8 returns the key as RFC 10073 PKCS#8, for handing a generated key to
// the workload that will hold it. The result is secret; the caller wipes it.
func (s *CompositeSigner) PKCS8() ([]byte, error) {
	var out []byte
	if err := s.priv.Use(func(sk []byte) error {
		encoded, err := boundarycrypto.CompositePKCS8(s.algorithm, sk)
		out = encoded
		return err
	}); err != nil {
		return nil, destroyedKeyError(err, destroyedCompositeKeyMsg)
	}
	return out, nil
}

// Destroy zeroizes and releases the locked private key. It is idempotent.
func (s *CompositeSigner) Destroy() {
	if s == nil || s.priv == nil {
		return
	}
	s.priv.Destroy()
}

// VerifyComposite verifies a composite signature made with an empty context.
func VerifyComposite(pub boundarycrypto.PublicKey, message, signature []byte) error {
	return boundarycrypto.CompositeVerify(pub, message, nil, signature)
}

// CreateCompositeCSR builds the PKCS#10 request for a composite subject key,
// signed by that key.
func CreateCompositeCSR(tmpl boundarycrypto.CertificateRequestTemplate, signer *CompositeSigner) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("pqc: a composite CSR needs its subject key")
	}
	oid, ok := boundarycrypto.CompositeX509OID(signer.Algorithm())
	if !ok {
		return nil, fmt.Errorf("pqc: %s is not a composite algorithm", signer.Algorithm())
	}
	return boundarycrypto.CreateOpaqueCertificateRequest(tmpl, oid, signer)
}

// ParseCompositeCSR is the parser for RFC 10073 PKCS#10 requests. recognized is
// false only when the request names no composite OID. Once either the subject
// key or the signature claims a composite algorithm, every field is checked
// strictly and a malformed or mixed request fails closed. The proof of
// possession covers both parts: a requester must hold both private keys.
func ParseCompositeCSR(csrDER []byte) (info boundarycrypto.CSRInfo, recognized bool, err error) {
	opaque, err := boundarycrypto.InspectOpaqueCSR(csrDER)
	if err != nil {
		return boundarycrypto.CSRInfo{}, false, err
	}
	alg, ok := boundarycrypto.CompositeX509Algorithm(opaque.PublicKeyAlgorithmOID)
	_, sigClaims := boundarycrypto.CompositeX509Algorithm(opaque.SignatureAlgorithmOID)
	if !ok && !sigClaims {
		return boundarycrypto.CSRInfo{}, false, nil
	}
	if !ok || opaque.SignatureAlgorithmOID != opaque.PublicKeyAlgorithmOID {
		return boundarycrypto.CSRInfo{}, true, errors.New("pqc: composite CSR subject and signature algorithms must match")
	}
	if len(opaque.PublicKeyAlgorithmParamsDER) != 0 || len(opaque.SignatureAlgorithmParamsDER) != 0 {
		return boundarycrypto.CSRInfo{}, true, errors.New("pqc: RFC 10073 composite AlgorithmIdentifier parameters must be absent")
	}
	pub := boundarycrypto.PublicKey{Algorithm: alg, DER: opaque.PublicKeyBytes}
	if err := boundarycrypto.CheckCompositePublicKey(pub); err != nil {
		return boundarycrypto.CSRInfo{}, true, err
	}
	if err := VerifyComposite(pub, opaque.RawTBS, opaque.Signature); err != nil {
		return boundarycrypto.CSRInfo{}, true, fmt.Errorf("pqc: composite CSR proof of possession: %w", err)
	}
	info = opaque.Info
	info.KeyAlgorithm = string(alg)
	info.KeyBits = len(opaque.PublicKeyBytes) * 8
	return info, true, nil
}

// CompositeLeafInfo describes the composite subject key of a certificate.
type CompositeLeafInfo struct {
	Algorithm            boundarycrypto.Algorithm
	MLDSAAlgorithm       boundarycrypto.Algorithm
	TraditionalAlgorithm boundarycrypto.Algorithm
	PublicKey            []byte
}

// InspectCompositeLeaf reports the composite subject key of a certificate. ok
// is false when the certificate's key is not composite.
func InspectCompositeLeaf(leafDER []byte) (CompositeLeafInfo, bool, error) {
	oid, key, params, err := boundarycrypto.InspectOpaqueSubjectPublicKey(leafDER)
	if err != nil {
		return CompositeLeafInfo{}, false, err
	}
	alg, ok := boundarycrypto.CompositeX509Algorithm(oid)
	if !ok {
		return CompositeLeafInfo{}, false, nil
	}
	if len(params) != 0 {
		return CompositeLeafInfo{}, true, errors.New("pqc: RFC 10073 composite AlgorithmIdentifier parameters must be absent")
	}
	pub := boundarycrypto.PublicKey{Algorithm: alg, DER: key}
	if err := boundarycrypto.CheckCompositePublicKey(pub); err != nil {
		return CompositeLeafInfo{}, true, err
	}
	mldsa, trad, _ := boundarycrypto.CompositeComponents(alg)
	return CompositeLeafInfo{Algorithm: alg, MLDSAAlgorithm: mldsa, TraditionalAlgorithm: trad, PublicKey: key}, true, nil
}
