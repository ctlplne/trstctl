// SPDX-License-Identifier: BUSL-1.1

package crypto

// SCEP (RFC 8894) CMS message handling, kept inside the AN-3 boundary so the protocol
// server (internal/protocols/scep) never touches crypto/* or the CMS library directly.
//
// A SCEP enrollment request (PKIOperation) is a CMS SignedData (the pkiMessage) carrying
// SCEP signed attributes (messageType, transactionID, senderNonce) and encapsulating a
// CMS EnvelopedData (the pkcsPKIEnvelope) that encrypts the PKCS#10 to the RA/CA. So the
// server must DECRYPT — a capability the rest of the boundary doesn't need — which is why
// SCEP needs an RA RSA key here. The reply (CertRep) is the inverse: the issued cert as a
// degenerate certs-only PKCS#7, enveloped to the requester, wrapped in a CA-signed
// SignedData echoing the transaction id and nonces.

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	"github.com/smallstep/pkcs7"
)

// SCEP messageType values (RFC 8894 §3.2.1.2).
const (
	SCEPMessagePKCSReq    = "19" // initial enrollment
	SCEPMessageRenewalReq = "17" // renewal
	SCEPMessageCertRep    = "3"  // CA response
)

// SCEP pkiStatus values.
const (
	scepStatusSuccess = "0"
	scepStatusFailure = "2"
)

// SCEP signed-attribute OIDs (the VeriSign arc, 2.16.840.1.113733.1.9.x).
var (
	oidSCEPMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidSCEPTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

var scepPKCS7EncryptMu sync.Mutex

// SCEPRequest is a parsed, decrypted SCEP enrollment request.
type SCEPRequest struct {
	MessageType   string
	TransactionID string
	SenderNonce   []byte
	CSRDER        []byte            // the decrypted PKCS#10
	signerCert    *x509.Certificate // CMS signer, potentially self-signed, used to encrypt the response
}

// RequiresRenewalAdmission distinguishes self-signed enrollment from
// requests carrying an issued credential. sscep 0.10.0 can send PKCSReq
// even when configured with the old key and certificate. The wire type
// alone cannot establish continuity or exempt a device from validation.
func (r *SCEPRequest) RequiresRenewalAdmission() bool {
	return r != nil && (r.MessageType == SCEPMessageRenewalReq ||
		(r.MessageType == SCEPMessagePKCSReq && r.signerCert != nil && VerifyCertificateSelfSignature(r.signerCert.Raw) != nil))
}

// The local issuer writes a single printable CN as PrintableString. Some
// clients always encode the same text as UTF8String. Compare both complete
// DER subjects against those two exact forms. Comparing parsed CNs alone
// would discard additional attributes, duplicates and RDN grouping.
func scepEquivalentCN(subject []byte, signer *x509.Certificate) bool {
	cn := signer.Subject.CommonName
	if cn == "" {
		return false
	}
	rdns := pkix.Name{CommonName: cn}.ToRDNSequence()
	issued, err := asn1.Marshal(rdns)
	if err != nil || !bytes.Equal(signer.RawSubject, issued) {
		return false
	}
	rdns[0][0].Value = asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(cn)}
	requested, err := asn1.Marshal(rdns)
	return err == nil && bytes.Equal(subject, requested)
}

// RenewalSignerDER returns a copy of the verified CMS signer only for a
// renewal of an identity it covers. Trust and standing are checked by the
// issuer. The inspector must read the CSR from this same request.
func (r *SCEPRequest) RenewalSignerDER(inspect func([]byte) (CSRInfo, error)) ([]byte, error) {
	if !r.RequiresRenewalAdmission() || r.signerCert == nil || r.signerCert.IsCA || inspect == nil {
		return nil, ErrCSRNotBoundToIdentity
	}
	info, err := inspect(r.CSRDER)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(info.identity.subject, r.signerCert.RawSubject) && scepEquivalentCN(info.identity.subject, r.signerCert) {
		// Only normalize this local copy. The usual typed SAN and issuance
		// checks still apply to the signed request.
		info.identity.subject = r.signerCert.RawSubject
	}
	if err := CSRInfoBoundToCertificateIdentity(info, r.signerCert); err != nil {
		return nil, err
	}
	return append([]byte(nil), r.signerCert.Raw...), nil
}

// ParseSCEPRequest parses a SCEP pkiMessage, verifies its CMS self-signature, reads the
// SCEP signed attributes, and decrypts the enclosed pkcsPKIEnvelope with the RA key,
// returning the inner PKCS#10. raCertDER/raKeyPKCS8 are the recipient (RA/CA) cert and its
// RSA private key, used only here. It fails closed on any malformed, unverifiable, or
// non-RSA input — this is the SCEP parser fuzz target.
func ParseSCEPRequest(pkiMessageDER, raCertDER, raKeyPKCS8 []byte) (*SCEPRequest, error) {
	return ParseSCEPRequestWithVerifier(pkiMessageDER, raCertDER, raKeyPKCS8, nil)
}

// ParseSCEPRequestWithVerifier is ParseSCEPRequest with an injected verifier for
// the enveloped PKCS#10 — the same feature-neutral seam EST and CMP use for
// subject algorithms the core parser cannot check (a pure ML-DSA request). The
// CMS signature and the RSA envelope are still verified here unconditionally;
// only the inner CSR's verification is delegated. A nil verifier keeps the
// strict core parser.
func ParseSCEPRequestWithVerifier(pkiMessageDER, raCertDER, raKeyPKCS8 []byte, verifyCSR func([]byte) error) (request *SCEPRequest, err error) {
	defer func() {
		if recover() != nil {
			request = nil
			err = errors.New("scep: CMS processing failed")
		}
	}()
	if verifyCSR == nil {
		verifyCSR = VerifyCertificateRequest
	}
	// Untrusted input: route through safeParsePKCS7 so a malformed CMS fails
	// closed with an error instead of panicking the decoder (FUZZ-001).
	p7, err := safeParsePKCS7(pkiMessageDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse pkiMessage: %w", err)
	}
	if len(p7.Signers) != 1 || len(p7.Certificates) == 0 || len(p7.Certificates) > 8 {
		return nil, errors.New("scep: bounded signer set requires one signer and at most eight certificates")
	}
	signerCert := p7.GetOnlySigner()
	if signerCert == nil {
		return nil, errors.New("scep: bounded signer set requires a matching signer certificate")
	}
	for _, cert := range p7.Certificates {
		if err := ValidateUntrustedPublicKey(cert.PublicKey); err != nil {
			return nil, fmt.Errorf("scep: signer certificate: %w", err)
		}
	}
	public, ok := signerCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("scep: signer public key must support RSA reply encryption")
	}
	// The signature comes first: a refusal that names the key is evidence for the operator only
	// when the sender holds that key.
	if err := safeVerifyPKCS7(p7); err != nil {
		return nil, fmt.Errorf("scep: verify pkiMessage signature: %w", err)
	}
	if public.N.BitLen() < 2048 {
		return nil, fmt.Errorf("scep: signer certificate: %w", &UnsupportedKeyError{
			Detail: fmt.Sprintf("the key that signed the request is RSA-%d, below the 2048 bits SCEP requests must be signed with", public.N.BitLen())})
	}

	var messageType string
	if err := p7.UnmarshalSignedAttribute(oidSCEPMessageType, &messageType); err != nil {
		return nil, fmt.Errorf("scep: read messageType: %w", err)
	}
	if messageType != SCEPMessagePKCSReq && messageType != SCEPMessageRenewalReq {
		return nil, fmt.Errorf("scep: unsupported messageType %q", messageType)
	}
	var transactionID string
	if err := p7.UnmarshalSignedAttribute(oidSCEPTransactionID, &transactionID); err != nil {
		return nil, fmt.Errorf("scep: read transactionID: %w", err)
	}
	if len(transactionID) == 0 || len(transactionID) > 64 {
		return nil, errors.New("scep: transactionID must be 1 to 64 printable ASCII characters")
	}
	for i := 0; i < len(transactionID); i++ {
		if transactionID[i] < '!' || transactionID[i] > '~' {
			return nil, errors.New("scep: transactionID must be 1 to 64 printable ASCII characters")
		}
	}
	var senderNonce []byte
	_ = p7.UnmarshalSignedAttribute(oidSCEPSenderNonce, &senderNonce)

	raKey, err := rsaKeyFromPKCS8(raKeyPKCS8)
	if err != nil {
		return nil, err
	}
	raCert, err := x509.ParseCertificate(raCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse RA cert: %w", err)
	}

	env, err := safeParsePKCS7(p7.Content)
	if err != nil {
		return nil, fmt.Errorf("scep: parse pkcsPKIEnvelope: %w", err)
	}
	// Implicit rejection (C0153, C0156): a forged key-transport block does the
	// same work as a well-formed one and fails at the content, not the padding.
	csrDER, err := safeDecryptPKCS7(env, raCert, scepImplicitRejectionKey{
		key: raKey, sessionKeyLen: cmsEnvelopeContentKeyLen(p7.Content),
	})
	if err != nil {
		return nil, fmt.Errorf("scep: decrypt pkcsPKIEnvelope: %w", err)
	}
	if err := verifyCSR(csrDER); err != nil {
		return nil, fmt.Errorf("scep: enveloped content is not a valid CSR: %w", err)
	}
	return &SCEPRequest{
		MessageType:   messageType,
		TransactionID: transactionID,
		SenderNonce:   senderNonce,
		CSRDER:        csrDER,
		signerCert:    signerCert,
	}, nil
}

// BuildSCEPSuccess builds a SCEP CertRep pkiMessage carrying the issued certificate: a
// signed CMS SignedData whose encrypted content (enveloped to the original requester)
// is the issued cert as a degenerate certs-only PKCS#7, echoing the request's transaction
// id and (as recipientNonce) its sender nonce. caCertDER/caKeyPKCS8 sign the reply.
func BuildSCEPSuccess(issuedCertDER, caCertDER, caKeyPKCS8 []byte, req *SCEPRequest) ([]byte, error) {
	caKey, err := rsaKeyFromPKCS8(caKeyPKCS8)
	if err != nil {
		return nil, err
	}
	return buildSCEPSuccess(issuedCertDER, caCertDER, caKey, req)
}

// BuildSCEPSuccessWithSigner is BuildSCEPSuccess for a reply-signing key that
// is not in this process: signer holds it (in production, the isolated signer)
// and signerCertDER is its certificate (C0153, C0156).
func BuildSCEPSuccessWithSigner(issuedCertDER, signerCertDER []byte, signer DigestSigner, req *SCEPRequest) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("scep: a reply signer is required")
	}
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, fmt.Errorf("scep: reply signer: %w", err)
	}
	return buildSCEPSuccess(issuedCertDER, signerCertDER, adapter, req)
}

func buildSCEPSuccess(issuedCertDER, signerCertDER []byte, key stdcrypto.Signer, req *SCEPRequest) ([]byte, error) {
	if req == nil || req.signerCert == nil {
		return nil, errors.New("scep: cannot build a reply without the requester certificate")
	}
	caCert, err := x509.ParseCertificate(signerCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse reply signer cert: %w", err)
	}

	degenerate, err := pkcs7.DegenerateCertificate(issuedCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: wrap issued cert: %w", err)
	}
	enveloped, err := encryptSCEPEnvelope(degenerate, []*x509.Certificate{req.signerCert})
	if err != nil {
		return nil, fmt.Errorf("scep: envelope reply to requester: %w", err)
	}

	sd, err := pkcs7.NewSignedData(enveloped)
	if err != nil {
		return nil, fmt.Errorf("scep: new reply SignedData: %w", err)
	}
	// The library's default digest is SHA-1; replies are signed with SHA-256,
	// which GetCACaps advertises.
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	caNonce, err := RandomBytes(16)
	if err != nil {
		return nil, err
	}
	attrs := []pkcs7.Attribute{
		{Type: oidSCEPMessageType, Value: SCEPMessageCertRep},
		{Type: oidSCEPPKIStatus, Value: scepStatusSuccess},
		{Type: oidSCEPTransactionID, Value: req.TransactionID},
		{Type: oidSCEPSenderNonce, Value: caNonce},
		{Type: oidSCEPRecipientNonce, Value: req.SenderNonce},
	}
	if err := sd.AddSigner(caCert, key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attrs}); err != nil {
		return nil, fmt.Errorf("scep: sign reply: %w", err)
	}
	return sd.Finish()
}

// BuildSCEPRequest builds a client SCEP PKCSReq pkiMessage: it envelopes csrDER to the RA
// (raCertDER) and signs the result with the client's self-signed cert, carrying the SCEP
// messageType/transactionID/senderNonce attributes. Used by enrolling clients and tests.
func BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER []byte, transactionID string) ([]byte, error) {
	return buildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, transactionID, SCEPMessagePKCSReq)
}

// BuildSCEPRenewalRequest signs a RenewalReq with the device's existing
// certificate. The enrollment service still requires a fresh challenge.
func BuildSCEPRenewalRequest(csrDER, currentCertDER, currentKeyPKCS8, raCertDER []byte, transactionID string) ([]byte, error) {
	return buildSCEPRequest(csrDER, currentCertDER, currentKeyPKCS8, raCertDER, transactionID, SCEPMessageRenewalReq)
}

func buildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER []byte, transactionID, messageType string) ([]byte, error) {
	raCert, err := x509.ParseCertificate(raCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse RA cert: %w", err)
	}
	clientCert, err := x509.ParseCertificate(clientCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse client cert: %w", err)
	}
	clientKey, err := rsaKeyFromPKCS8(clientKeyPKCS8)
	if err != nil {
		return nil, err
	}
	enveloped, err := encryptSCEPEnvelope(csrDER, []*x509.Certificate{raCert})
	if err != nil {
		return nil, fmt.Errorf("scep: envelope CSR to RA: %w", err)
	}
	sd, err := pkcs7.NewSignedData(enveloped)
	if err != nil {
		return nil, fmt.Errorf("scep: new request SignedData: %w", err)
	}
	nonce, err := RandomBytes(16)
	if err != nil {
		return nil, err
	}
	attrs := []pkcs7.Attribute{
		{Type: oidSCEPMessageType, Value: messageType},
		{Type: oidSCEPTransactionID, Value: transactionID},
		{Type: oidSCEPSenderNonce, Value: nonce},
	}
	if err := sd.AddSigner(clientCert, clientKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attrs}); err != nil {
		return nil, fmt.Errorf("scep: sign request: %w", err)
	}
	return sd.Finish()
}

// ParseSCEPResponse parses a SCEP CertRep, checks pkiStatus is success, decrypts the reply
// envelope with the requester's key, and returns the issued certificate DER. Used by SCEP
// clients and tests.
func ParseSCEPResponse(replyDER, recipientCertDER, recipientKeyPKCS8 []byte) ([]byte, error) {
	// Untrusted input: route through safeParsePKCS7 (FUZZ-001).
	p7, err := safeParsePKCS7(replyDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse CertRep: %w", err)
	}
	if err := safeVerifyPKCS7(p7); err != nil {
		return nil, fmt.Errorf("scep: verify CertRep signature: %w", err)
	}
	var status string
	if err := p7.UnmarshalSignedAttribute(oidSCEPPKIStatus, &status); err != nil {
		return nil, fmt.Errorf("scep: read pkiStatus: %w", err)
	}
	if status != scepStatusSuccess {
		return nil, fmt.Errorf("scep: CA returned pkiStatus %q (not success)", status)
	}
	recipientCert, err := x509.ParseCertificate(recipientCertDER)
	if err != nil {
		return nil, fmt.Errorf("scep: parse recipient cert: %w", err)
	}
	recipientKey, err := rsaKeyFromPKCS8(recipientKeyPKCS8)
	if err != nil {
		return nil, err
	}
	env, err := safeParsePKCS7(p7.Content)
	if err != nil {
		return nil, fmt.Errorf("scep: parse reply envelope: %w", err)
	}
	inner, err := safeDecryptPKCS7(env, recipientCert, recipientKey)
	if err != nil {
		return nil, fmt.Errorf("scep: decrypt reply: %w", err)
	}
	innerP7, err := safeParsePKCS7(inner)
	if err != nil || len(innerP7.Certificates) == 0 {
		return nil, fmt.Errorf("scep: reply carried no certificate: %w", err)
	}
	return innerP7.Certificates[0].Raw, nil
}

func encryptSCEPEnvelope(content []byte, recipients []*x509.Certificate) ([]byte, error) {
	scepPKCS7EncryptMu.Lock()
	defer scepPKCS7EncryptMu.Unlock()

	previous := pkcs7.ContentEncryptionAlgorithm
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	defer func() {
		pkcs7.ContentEncryptionAlgorithm = previous
	}()

	return safeEncryptPKCS7(content, recipients)
}

func rsaKeyFromPKCS8(pkcs8 []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("scep: parse RSA key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("scep: key is not RSA (SCEP requires RSA key transport)")
	}
	return rk, nil
}

// scepReplyKey is referenced to keep the stdcrypto import meaningful even if the CMS
// library's signatures change; AddSigner accepts an stdcrypto.PrivateKey (*rsa.PrivateKey
// satisfies it).
var _ stdcrypto.PrivateKey = (*rsa.PrivateKey)(nil)

// oidChallengePassword is the PKCS#9 challengePassword attribute (1.2.840.113549.1.9.7).
// MDM platforms (Intune, JAMF) put a one-time challenge in this CSR attribute so only a
// device they provisioned can enroll via SCEP (S8.5).
var oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}

type scepCSRAttr struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

type scepCSRInfo struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  asn1.RawValue
	Attributes []scepCSRAttr `asn1:"tag:0"`
}

type scepCSR struct {
	Info   scepCSRInfo
	SigAlg asn1.RawValue
	Sig    asn1.BitString
}

// ChallengePasswordFromCSR extracts the PKCS#9 challengePassword from a PKCS#10, or "" if
// absent. It does not verify the CSR signature (the caller already does, or will via the
// issuance path); it only reads the attribute, so it stays cheap and side-effect-free.
func ChallengePasswordFromCSR(csrDER []byte) (string, error) {
	var csr scepCSR
	if _, err := asn1.Unmarshal(csrDER, &csr); err != nil {
		return "", fmt.Errorf("scep: parse CSR for challenge: %w", err)
	}
	for _, attr := range csr.Info.Attributes {
		if !attr.Type.Equal(oidChallengePassword) {
			continue
		}
		var ds asn1.RawValue
		if _, err := asn1.Unmarshal(attr.Values.Bytes, &ds); err == nil && isASN1StringTag(ds.Tag) {
			return string(ds.Bytes), nil
		}
		break
	}
	parsed, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return "", fmt.Errorf("scep: parse CSR attributes for challenge: %w", err)
	}
	for _, attr := range parsed.Attributes { //nolint:staticcheck // PKCS#9 challengePassword is a CSR attribute; this fallback decodes Go-generated challengePassword test CSRs.
		if !attr.Type.Equal(oidChallengePassword) {
			continue
		}
		for _, set := range attr.Value {
			for _, atv := range set {
				if !atv.Type.Equal(oidChallengePassword) {
					continue
				}
				if s, ok := atv.Value.(string); ok {
					return s, nil
				}
			}
		}
	}
	return "", nil
}

func isASN1StringTag(tag int) bool {
	switch tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, asn1.TagBMPString:
		return true
	default:
		return false
	}
}
