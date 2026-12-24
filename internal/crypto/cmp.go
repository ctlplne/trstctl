// SPDX-License-Identifier: BUSL-1.1

package crypto

// CMP (RFC 4210 / CMPv3) message handling for the p10cr enrollment flow, kept inside the
// AN-3 boundary. A CMP PKIMessage is {header, body, protection, extraCerts}. We implement
// the PKCS#10-carrying request body (p10cr, [4]) with signature-based PKIProtection over
// the ProtectedPart ::= SEQUENCE { header, body }, and the certification response (cp,
// [3]) carrying the issued certificate in cleartext (CMP responses are signed, not
// encrypted). This reuses the existing CSR path; only the message envelope is new ASN.1.
//
// Self-consistent by construction (client and server share these structures); RFC-exact
// interop (the EJBCA/OpenSSL `cmp` differential) is a CI-backstop, like SCEP's libest diff.

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

const (
	cmpPvno2021 = 3 // cmp2021(3)

	cmpBodyTagP10cr = 4 // PKIBody p10cr [4] CertificationRequest
	cmpBodyTagCP    = 3 // PKIBody cp    [3] CertRepMessage

	cmpStatusAccepted  = 0 // PKIStatus accepted(0)
	cmpStatusRejection = 2
)

var (
	oidSigRSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

// cmpHeader is the subset of PKIHeader (RFC 4210 §5.1.1) we populate. The
// explicit context tags follow the ASN.1 module exactly: messageTime [0],
// protectionAlg [1], senderKID [2], transactionID [4], senderNonce [5],
// recipNonce [6], generalInfo [8]. messageTime, senderKID and generalInfo were
// previously omitted (INTEROP-006); messageTime is REQUIRED-in-practice by
// stock CMP servers (EJBCA/OpenSSL) and senderKID/generalInfo (the implicit-
// confirm hint) are populated so the header is RFC-shaped, not a minimal stub.
type cmpHeader struct {
	Pvno          int
	Sender        asn1.RawValue            // GeneralName
	Recipient     asn1.RawValue            // GeneralName
	MessageTime   time.Time                `asn1:"optional,explicit,tag:0,generalized"`
	ProtectionAlg pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:1"`
	SenderKID     []byte                   `asn1:"optional,explicit,tag:2"`
	TransactionID []byte                   `asn1:"optional,explicit,tag:4"`
	SenderNonce   []byte                   `asn1:"optional,explicit,tag:5"`
	RecipNonce    []byte                   `asn1:"optional,explicit,tag:6"`
	GeneralInfo   []cmpInfoTypeAndValue    `asn1:"optional,explicit,tag:8"`
}

// cmpInfoTypeAndValue is InfoTypeAndValue (RFC 4210 §5.3.19), the element type of
// generalInfo. We carry id-it-implicitConfirm to advertise implicit confirmation,
// the common interop hint.
type cmpInfoTypeAndValue struct {
	InfoType  asn1.ObjectIdentifier
	InfoValue asn1.RawValue `asn1:"optional"`
}

// id-it-implicitConfirm (RFC 4210 §5.3.19.13): {id-it 13}.
var oidITImplicitConfirm = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 4, 13}

// cmpMessage is PKIMessage.
type cmpMessage struct {
	Header     cmpHeader
	Body       asn1.RawValue   // PKIBody CHOICE ([4] p10cr or [3] cp)
	Protection asn1.BitString  `asn1:"optional,explicit,tag:0"`
	ExtraCerts []asn1.RawValue `asn1:"optional,explicit,tag:1"`
}

// cmpProtectedPart is what the protection signature covers.
type cmpProtectedPart struct {
	Header cmpHeader
	Body   asn1.RawValue
}

// --- response (cp) structures ----------------------------------------------

type cmpStatusInfo struct {
	Status       int
	StatusString []asn1.RawValue `asn1:"optional"`
	FailInfo     asn1.BitString  `asn1:"optional"`
}

type cmpCertifiedKeyPair struct {
	CertOrEncCert asn1.RawValue // CertOrEncCert CHOICE: certificate [0] CMPCertificate.
}

type cmpCertResponse struct {
	CertReqID        int
	Status           cmpStatusInfo
	CertifiedKeyPair cmpCertifiedKeyPair `asn1:"optional"`
}

type cmpCertRepMessage struct {
	Response []cmpCertResponse
}

// CMPRequest is a parsed, protection-verified CMP p10cr request.
type CMPRequest struct {
	Pvno          int
	CSRDER        []byte
	TransactionID []byte
	SenderNonce   []byte
	// ProtectionCertificateDER is the certificate whose key protected this
	// message, surfaced only after its signature and configured chain verify.
	// The served layer uses its serial and issuer to check current standing.
	ProtectionCertificateDER []byte
	// ProtectionChainDER is the verified leaf-to-anchor path. Each non-anchor
	// member needs a current revocation decision from its actual issuer.
	ProtectionChainDER [][]byte
	// ProtectionCommonName is the subject CN of the AUTHENTICATED protection
	// identity — the certificate that signed the PKIMessage and chained to the
	// configured anchors. Surfaced so the serving layer can audit WHO enrolled,
	// not merely that someone authenticated did (AUD-201 follow-up H1/V22).
	// Empty when no anchor verification ran (harness-only paths).
	ProtectionCommonName string
}

// CMPUnsupportedBodyError is a well-formed PKIMessage whose body is not a
// p10cr. It carries the request header so the server can answer with a CMP
// error message that names the body types it serves.
type CMPUnsupportedBodyError struct {
	Tag           int
	Name          string
	Pvno          int
	TransactionID []byte
	SenderNonce   []byte
}

func (e *CMPUnsupportedBodyError) Error() string {
	return fmt.Sprintf("cmp: not a p10cr body (%s, tag %d)", e.Name, e.Tag)
}

// CMPRefusedError is a refusal of a request whose header parsed. It carries
// that header so the server can answer with a signed CMP error message that
// the client matches to its request, instead of a bare HTTP status.
type CMPRefusedError struct {
	Pvno          int
	TransactionID []byte
	SenderNonce   []byte
	Err           error
}

func (e *CMPRefusedError) Error() string { return e.Err.Error() }
func (e *CMPRefusedError) Unwrap() error { return e.Err }

// CMPFailInfo is a PKIFailureInfo bit position (RFC 9810 section 5.2.3).
type CMPFailInfo int

const (
	// CMPFailBadRequest is badRequest(2): the request is not one this server answers.
	CMPFailBadRequest CMPFailInfo = 2
	// CMPFailSignerNotTrusted is signerNotTrusted(20): the protection certificate is not accepted.
	CMPFailSignerNotTrusted CMPFailInfo = 20
	// CMPFailNotAuthorized is notAuthorized(23): the sender may not ask for this.
	CMPFailNotAuthorized CMPFailInfo = 23
)

func (f CMPFailInfo) bitString() asn1.BitString {
	bytes := make([]byte, int(f)/8+1)
	bytes[int(f)/8] = 0x80 >> (int(f) % 8)
	return asn1.BitString{Bytes: bytes, BitLength: int(f) + 1}
}

// cmpBodyNames are the PKIBody choices of RFC 4210 section 5.1.2 by tag.
var cmpBodyNames = [...]string{
	0: "ir", 1: "ip", 2: "cr", 3: "cp", 4: "p10cr", 5: "popdecc", 6: "popdecr", 7: "kur", 8: "kup",
	9: "krr", 10: "krp", 11: "rr", 12: "rp", 13: "ccr", 14: "ccp", 15: "ckuann", 16: "cann", 17: "rann",
	18: "crlann", 19: "pkiconf", 20: "nested", 21: "genm", 22: "genp", 23: "error", 24: "certConf",
	25: "pollReq", 26: "pollRep",
}

func cmpBodyName(body asn1.RawValue) string {
	if body.Class == asn1.ClassContextSpecific && body.Tag >= 0 && body.Tag < len(cmpBodyNames) {
		return cmpBodyNames[body.Tag]
	}
	return "an unknown body type"
}

// cmpBodyTagError is PKIBody error [23] ErrorMsgContent.
const cmpBodyTagError = 23

type cmpErrorMsgContent struct {
	Status       cmpStatusInfo
	ErrorDetails []asn1.RawValue `asn1:"optional"`
}

// BuildCMPErrorResponse builds a signature-protected CMP error message for a
// request the server cannot serve, echoing the request's transaction id and
// nonce. The text goes in the status string and the error details, where
// `openssl cmp` prints it. extraCertsDER follow the signer certificate so a
// client that trusts only a root can build the path.
func BuildCMPErrorResponse(text string, signerCertDER []byte, signer DigestSigner, req *CMPUnsupportedBodyError, extraCertsDER ...[]byte) ([]byte, error) {
	return BuildCMPRefusal(text, CMPFailBadRequest, signerCertDER, signer, req.Pvno, req.TransactionID, req.SenderNonce, extraCertsDER...)
}

// BuildCMPRefusal builds a signed CMP error message with the given failure bit
// for the request that carried pvno, transactionID and senderNonce.
func BuildCMPRefusal(text string, fail CMPFailInfo, signerCertDER []byte, signer DigestSigner, pvno int, transactionID, senderNonce []byte, extraCertsDER ...[]byte) ([]byte, error) {
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, fmt.Errorf("cmp: response signer: %w", err)
	}
	return buildCMPErrorResponse(text, fail, signerCertDER, adapter, pvno, transactionID, senderNonce, extraCertsDER)
}

// BuildCMPErrorResponseWithKey is BuildCMPErrorResponse for a protection key
// held in this process as PKCS#8.
func BuildCMPErrorResponseWithKey(text string, caCertDER, caKeyPKCS8 []byte, req *CMPUnsupportedBodyError) ([]byte, error) {
	return BuildCMPRefusalWithKey(text, CMPFailBadRequest, caCertDER, caKeyPKCS8, req.Pvno, req.TransactionID, req.SenderNonce)
}

// BuildCMPRefusalWithKey is BuildCMPRefusal for a protection key held in this
// process as PKCS#8.
func BuildCMPRefusalWithKey(text string, fail CMPFailInfo, caCertDER, caKeyPKCS8 []byte, pvno int, transactionID, senderNonce []byte) ([]byte, error) {
	key, err := x509.ParsePKCS8PrivateKey(caKeyPKCS8)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse key: %w", err)
	}
	signer, ok := key.(stdcrypto.Signer)
	if !ok {
		return nil, errors.New("cmp: key is not a signer")
	}
	return buildCMPErrorResponse(text, fail, caCertDER, signer, pvno, transactionID, senderNonce, nil)
}

func buildCMPErrorResponse(text string, fail CMPFailInfo, caCertDER []byte, key stdcrypto.Signer, pvno int, transactionID, senderNonce []byte, extraCertsDER [][]byte) ([]byte, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse CA cert: %w", err)
	}
	sender, err := generalNameDirectory(caCert.Subject)
	if err != nil {
		return nil, err
	}
	free := func() ([]asn1.RawValue, error) {
		der, err := asn1.MarshalWithParams(text, "utf8")
		return []asn1.RawValue{{FullBytes: der}}, err
	}
	statusString, err := free()
	if err != nil {
		return nil, err
	}
	content := cmpErrorMsgContent{
		Status:       cmpStatusInfo{Status: cmpStatusRejection, StatusString: statusString, FailInfo: fail.bitString()},
		ErrorDetails: statusString,
	}
	contentDER, err := asn1.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("cmp: marshal ErrorMsgContent: %w", err)
	}
	body := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: cmpBodyTagError, IsCompound: true, Bytes: contentDER}
	alg, err := protectionAlgFor(key)
	if err != nil {
		return nil, err
	}
	if pvno == 0 {
		pvno = cmpPvno2021
	}
	header := cmpHeader{
		Pvno: pvno, Sender: sender, Recipient: sender, MessageTime: time.Now().UTC(),
		ProtectionAlg: alg, SenderKID: skiOf(caCert),
		TransactionID: transactionID, SenderNonce: senderNonce, RecipNonce: senderNonce,
	}
	prot, err := signProtectedPart(header, body, key)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(cmpMessage{Header: header, Body: body, Protection: prot, ExtraCerts: cmpExtraCerts(caCertDER, extraCertsDER)})
}

// cmpExtraCerts lists the signer certificate first, then the certificates that
// lead from it to a root the client trusts.
func cmpExtraCerts(signerDER []byte, more [][]byte) []asn1.RawValue {
	out := []asn1.RawValue{rawCert(signerDER)}
	for _, der := range more {
		out = append(out, rawCert(der))
	}
	return out
}

var (
	// ErrCMPCSRNotBound is returned when the fail-closed binding policy refuses a
	// CSR whose identifiers the protection identity does not authorize.
	ErrCMPCSRNotBound = errors.New("cmp: CSR identifiers are not authorized by the protection identity")
	// ErrCMPProtectionRejected is returned when the request did not carry a
	// usable protection identity, its proof did not verify, or it did not chain
	// to an operator-configured anchor. The serving layer can therefore produce
	// a typed credential diagnosis without matching security-sensitive prose.
	ErrCMPProtectionRejected = errors.New("cmp: PKIMessage protection identity rejected")
	// ErrCMPNoProtectionCertificate is a request that carried no certificate
	// at all (no extraCerts), so nothing could be checked. It wraps
	// ErrCMPProtectionRejected.
	ErrCMPNoProtectionCertificate = errors.New("cmp: the request carried no protection certificate")
	// ErrCMPIncompleteChain is a request whose protection certificate was issued
	// by a CA that the request did not send and the server does not hold as an
	// anchor. It wraps ErrCMPProtectionRejected.
	ErrCMPIncompleteChain = errors.New("cmp: the protection certificate arrived without its issuing CA certificate")
)

// CMPBindPolicy governs whether the carried CSR must be authorized by the
// authenticated protection identity (AUD-201 follow-up H1/V22).
type CMPBindPolicy int

const (
	// CMPBindCSRToProtectionIdentity is the fail-closed default: every
	// identifier the CSR requests (subject CN and every SAN) must be present
	// on the certificate that protected the message. A device can renew or
	// re-shape its own identity; it cannot enroll names belonging to anyone
	// else, so one stolen device credential stays one device in blast radius.
	CMPBindCSRToProtectionIdentity CMPBindPolicy = iota
	// CMPAllowRAEnrollment is the explicit RFC 4210 registration-authority
	// opt-in: an authenticated RA may request certificates on behalf of third
	// parties, so the CSR's names are not compared to the RA's own. Off by
	// default; enabling it is a deployment decision
	// (protocols.cmp_allow_ra_enrollment).
	CMPAllowRAEnrollment
)

// BuildCMPRequest builds a signature-protected CMP p10cr PKIMessage carrying csrDER,
// protected by the client's key and carrying the client cert in extraCerts. Used by CMP
// clients and tests.
func BuildCMPRequest(csrDER, signerCertDER, signerKeyPKCS8, transactionID, senderNonce []byte) ([]byte, error) {
	signerCert, err := x509.ParseCertificate(signerCertDER)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse signer cert: %w", err)
	}
	sender, err := generalNameDirectory(signerCert.Subject)
	if err != nil {
		return nil, err
	}
	body := choiceRaw(cmpBodyTagP10cr, csrDER)

	requestKey, err := x509.ParsePKCS8PrivateKey(signerKeyPKCS8)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse key: %w", err)
	}
	requestSigner, ok := requestKey.(stdcrypto.Signer)
	if !ok {
		return nil, errors.New("cmp: key is not a signer")
	}
	alg, err := protectionAlgFor(requestSigner)
	if err != nil {
		return nil, err
	}
	header := cmpHeader{
		Pvno:          cmpPvno2021,
		Sender:        sender,
		Recipient:     sender,
		MessageTime:   time.Now().UTC(),
		ProtectionAlg: alg,
		SenderKID:     skiOf(signerCert),
		TransactionID: transactionID,
		SenderNonce:   senderNonce,
		GeneralInfo:   []cmpInfoTypeAndValue{{InfoType: oidITImplicitConfirm}},
	}
	prot, err := signProtectedPart(header, body, requestSigner)
	if err != nil {
		return nil, err
	}
	msg := cmpMessage{
		Header:     header,
		Body:       body,
		Protection: prot,
		ExtraCerts: []asn1.RawValue{rawCert(signerCertDER)},
	}
	return asn1.Marshal(msg)
}

// ParseCMPRequest parses a CMP p10cr PKIMessage, verifies its signature protection against
// the certificate in extraCerts, and returns the carried PKCS#10. Fails closed on any
// malformed, unprotected, or unverifiable input — the CMP parser fuzz target.
func ParseCMPRequest(der []byte) (*CMPRequest, error) {
	return ParseCMPRequestWithVerifier(der, VerifyCertificateRequest)
}

// ParseCMPRequestWithVerifier is ParseCMPRequest with an injected verifier for the
// CARRIED PKCS#10 — the feature-neutral seam for subject algorithms the Go toolchain
// cannot check yet, mirroring EST's CSRVerifier. The PKIMessage protection is still
// verified here, unconditionally, against the classical extraCerts identity; only the
// inner CSR's verification is delegated. A nil verifier keeps the strict core parser.
func ParseCMPRequestWithVerifier(der []byte, verifyCSR func([]byte) error) (*CMPRequest, error) {
	return ParseCMPRequestWithTrust(der, verifyCSR, nil, CMPBindCSRToProtectionIdentity)
}

// CMPTrustAnchors is the pre-parsed, immutable trust-anchor set a CMP mount
// verifies protection identities against. Anchors are loaded once at startup
// and never mutate, yet the verifier used to re-parse every anchor and rebuild
// an x509.CertPool per message (AUD-201 follow-up E3/V33). The type is opaque
// so protocol packages carry it without importing crypto/x509 (AN-3; precedent:
// OpaqueCSR).
type CMPTrustAnchors struct {
	roots *x509.CertPool
	count int
}

// NewCMPTrustAnchors parses the anchor set once. Nil/empty input yields a nil
// handle, which Empty() reports — the fail-closed served endpoint refuses to
// enroll in that state, while differential harnesses that authenticate another
// way pass none deliberately.
func NewCMPTrustAnchors(anchorsDER [][]byte) (*CMPTrustAnchors, error) {
	if len(anchorsDER) == 0 {
		return nil, nil
	}
	roots := x509.NewCertPool()
	for i, der := range anchorsDER {
		anchor, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("cmp: parse CMP trust anchor %d: %w", i, err)
		}
		roots.AddCert(anchor)
	}
	return &CMPTrustAnchors{roots: roots, count: len(anchorsDER)}, nil
}

// Empty reports whether the handle carries no anchors.
func (a *CMPTrustAnchors) Empty() bool { return a == nil || a.count == 0 }

// ParseCMPRequestWithTrust is ParseCMPRequestWithVerifier with the trust anchors
// the PKIMessage's protection identity must chain to.
//
// This parameter is what makes the protection check mean anything. The signer
// identity arrives in the message's own extraCerts field, so verifying the
// protection against it proves only that whoever composed the message also held
// the key they shipped with it — a self-signed pair satisfies that trivially.
// Chaining extraCerts[0] to an operator-configured anchor is what turns
// "internally consistent" into "issued by someone we trust".
//
// anchors may be nil ONLY for a caller that authenticates the client some other
// way (the differential harnesses do; the served endpoint does not). Passing
// none is therefore explicit at every call site rather than the default.
//
// policy applies only when anchors verified a protection identity: with no
// authenticated identity there is nothing to bind to, so harness-only
// anchorless paths are unaffected. The served endpoint always has anchors.
func ParseCMPRequestWithTrust(der []byte, verifyCSR func([]byte) error, anchors *CMPTrustAnchors, policy CMPBindPolicy) (*CMPRequest, error) {
	return ParseCMPRequestWithTrustInspector(der, verifyCSR, nil, anchors, policy)
}

// ParseCMPRequestWithTrustInspector is ParseCMPRequestWithTrust with an injected
// inspector for the carried PKCS#10's names. The identity-binding policy needs
// the CSR's requested names; the core parser cannot read a pure ML-DSA request,
// so without an inspector such a CSR passed the verifier seam and was then
// refused at binding. The inspector is the same PQC-aware seam EST uses; nil
// keeps the core parser for binding.
func ParseCMPRequestWithTrustInspector(der []byte, verifyCSR func([]byte) error, inspectCSR func([]byte) (CSRInfo, error), anchors *CMPTrustAnchors, policy CMPBindPolicy) (*CMPRequest, error) {
	if verifyCSR == nil {
		verifyCSR = VerifyCertificateRequest
	}
	var msg cmpMessage
	if rest, err := asn1.Unmarshal(der, &msg); err != nil {
		return nil, fmt.Errorf("cmp: parse PKIMessage: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("cmp: trailing data after PKIMessage")
	}
	refused := func(err error) error {
		return &CMPRefusedError{Pvno: msg.Header.Pvno, TransactionID: msg.Header.TransactionID, SenderNonce: msg.Header.SenderNonce, Err: err}
	}
	if msg.Body.Class != asn1.ClassContextSpecific || msg.Body.Tag != cmpBodyTagP10cr {
		return nil, &CMPUnsupportedBodyError{
			Tag: msg.Body.Tag, Name: cmpBodyName(msg.Body),
			Pvno: msg.Header.Pvno, TransactionID: msg.Header.TransactionID, SenderNonce: msg.Header.SenderNonce,
		}
	}
	if len(msg.ExtraCerts) == 0 {
		return nil, refused(fmt.Errorf("%w: %w", ErrCMPProtectionRejected, ErrCMPNoProtectionCertificate))
	}
	signerCert, err := x509.ParseCertificate(msg.ExtraCerts[0].FullBytes)
	if err != nil {
		return nil, refused(fmt.Errorf("%w: parse extraCert: %v", ErrCMPProtectionRejected, err))
	}
	if err := ValidateUntrustedPublicKey(signerCert.PublicKey); err != nil {
		return nil, refused(fmt.Errorf("%w: %v", ErrCMPProtectionRejected, err))
	}
	identityVerified := false
	var verifiedChain []*x509.Certificate
	if !anchors.Empty() {
		verifiedChain, err = verifyCMPProtectionIdentity(signerCert, msg.ExtraCerts[1:], anchors)
		if err != nil {
			return nil, refused(err)
		}
		identityVerified = true
	}
	if err := verifyProtection(msg.Header, msg.Body, msg.Protection, signerCert); err != nil {
		return nil, refused(fmt.Errorf("%w: verify protection: %v", ErrCMPProtectionRejected, err))
	}
	csrDER := msg.Body.Bytes
	if err := verifyCSR(csrDER); err != nil {
		return nil, refused(fmt.Errorf("cmp: body is not a valid CSR: %w", err))
	}
	if identityVerified && policy == CMPBindCSRToProtectionIdentity {
		if err := csrBoundToProtectionIdentity(csrDER, inspectCSR, signerCert); err != nil {
			return nil, refused(err)
		}
	}
	req := &CMPRequest{Pvno: msg.Header.Pvno, CSRDER: csrDER, TransactionID: msg.Header.TransactionID, SenderNonce: msg.Header.SenderNonce}
	if identityVerified {
		req.ProtectionCommonName = signerCert.Subject.CommonName
		req.ProtectionCertificateDER = append([]byte(nil), signerCert.Raw...)
		for _, cert := range verifiedChain {
			req.ProtectionChainDER = append(req.ProtectionChainDER, append([]byte(nil), cert.Raw...))
		}
	}
	return req, nil
}

// csrBoundToProtectionIdentity enforces the fail-closed H1/V22 binding: every
// identifier the CSR requests must already be asserted by the certificate that
// protected the message. CMP authenticated WHO was asking and then ignored the
// answer — any client chaining to the anchors could enroll for ANY name the
// profile suffix admitted, so one stolen device credential was tenant-wide in
// blast radius. It shares CSRBoundToCertificateIdentity with EST/agent so the
// one binding rule cannot drift between mounts, wrapping the shared refusal in
// the CMP sentinel the handler maps to its RFC 4210 failInfo.
func csrBoundToProtectionIdentity(csrDER []byte, inspectCSR func([]byte) (CSRInfo, error), protection *x509.Certificate) error {
	var err error
	if inspectCSR != nil {
		info, inspectErr := inspectCSR(csrDER)
		if inspectErr != nil {
			return fmt.Errorf("cmp: inspect CSR for identity binding: %w", inspectErr)
		}
		err = CSRInfoBoundToCertificateIdentity(info, protection)
	} else {
		err = CSRBoundToCertificateIdentity(csrDER, protection)
	}
	if errors.Is(err, ErrCSRNotBoundToIdentity) {
		return fmt.Errorf("%w: %v", ErrCMPCSRNotBound, err)
	}
	return err
}

// BuildCMPResponse builds a signature-protected CMP cp PKIMessage carrying the issued
// certificate (cleartext), echoing the request transaction id, signed by the CA.
func BuildCMPResponse(issuedCertDER, caCertDER, caKeyPKCS8 []byte, req *CMPRequest) ([]byte, error) {
	key, err := x509.ParsePKCS8PrivateKey(caKeyPKCS8)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse key: %w", err)
	}
	signer, ok := key.(stdcrypto.Signer)
	if !ok {
		return nil, errors.New("cmp: key is not a signer")
	}
	return buildCMPResponse(issuedCertDER, caCertDER, signer, req, nil)
}

// BuildCMPResponseWithSigner is BuildCMPResponse for a protection key that is
// not in this process: signer holds it (in production, the isolated signer)
// and signerCertDER is its certificate (C0153, C0156).
func BuildCMPResponseWithSigner(issuedCertDER, signerCertDER []byte, signer DigestSigner, req *CMPRequest, extraCertsDER ...[]byte) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("cmp: a response signer is required")
	}
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, fmt.Errorf("cmp: response signer: %w", err)
	}
	return buildCMPResponse(issuedCertDER, signerCertDER, adapter, req, extraCertsDER)
}

func buildCMPResponse(issuedCertDER, caCertDER []byte, key stdcrypto.Signer, req *CMPRequest, extraCertsDER [][]byte) ([]byte, error) {
	if req == nil {
		return nil, errors.New("cmp: request is required")
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("cmp: parse CA cert: %w", err)
	}
	sender, err := generalNameDirectory(caCert.Subject)
	if err != nil {
		return nil, err
	}
	rep := cmpCertRepMessage{
		Response: []cmpCertResponse{{
			CertReqID: 0,
			Status:    cmpStatusInfo{Status: cmpStatusAccepted},
			CertifiedKeyPair: cmpCertifiedKeyPair{
				CertOrEncCert: choiceRaw(0, issuedCertDER),
			},
		}},
	}
	repDER, err := asn1.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("cmp: marshal CertRepMessage: %w", err)
	}
	body := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: cmpBodyTagCP, IsCompound: true, Bytes: repDER}

	alg, err := protectionAlgFor(key)
	if err != nil {
		return nil, err
	}
	pvno := req.Pvno
	if pvno == 0 {
		pvno = cmpPvno2021
	}
	header := cmpHeader{
		Pvno:          pvno,
		Sender:        sender,
		Recipient:     sender,
		MessageTime:   time.Now().UTC(),
		ProtectionAlg: alg,
		SenderKID:     skiOf(caCert),
		TransactionID: req.TransactionID,
		SenderNonce:   req.SenderNonce,
		RecipNonce:    req.SenderNonce,
		GeneralInfo:   []cmpInfoTypeAndValue{{InfoType: oidITImplicitConfirm}},
	}
	prot, err := signProtectedPart(header, body, key)
	if err != nil {
		return nil, err
	}
	msg := cmpMessage{Header: header, Body: body, Protection: prot, ExtraCerts: cmpExtraCerts(caCertDER, extraCertsDER)}
	return asn1.Marshal(msg)
}

// ParseCMPResponse parses a CMP cp PKIMessage, checks the status is accepted, and returns
// the issued certificate DER.
func ParseCMPResponse(der []byte) ([]byte, error) {
	var msg cmpMessage
	if rest, err := asn1.Unmarshal(der, &msg); err != nil {
		return nil, fmt.Errorf("cmp: parse response: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("cmp: trailing data after response PKIMessage")
	}
	if msg.Body.Class != asn1.ClassContextSpecific || msg.Body.Tag != cmpBodyTagCP {
		return nil, fmt.Errorf("cmp: not a cp body (tag %d)", msg.Body.Tag)
	}
	var rep cmpCertRepMessage
	if rest, err := asn1.Unmarshal(msg.Body.Bytes, &rep); err != nil {
		return nil, fmt.Errorf("cmp: parse CertRepMessage: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("cmp: trailing data after CertRepMessage")
	}
	if len(rep.Response) == 0 {
		return nil, errors.New("cmp: empty CertRepMessage")
	}
	r := rep.Response[0]
	if r.Status.Status != cmpStatusAccepted {
		return nil, fmt.Errorf("cmp: request rejected (status %d)", r.Status.Status)
	}
	cert := r.CertifiedKeyPair.CertOrEncCert
	if cert.Class != asn1.ClassContextSpecific || cert.Tag != 0 {
		return nil, fmt.Errorf("cmp: response carried unsupported CertOrEncCert choice tag %d", cert.Tag)
	}
	certDER := cert.Bytes
	if len(certDER) == 0 {
		return nil, errors.New("cmp: response carried no certificate")
	}
	return certDER, nil
}

// --- helpers ----------------------------------------------------------------

func choiceRaw(tag int, inner []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner}
}

func rawCert(der []byte) asn1.RawValue {
	return asn1.RawValue{FullBytes: der}
}

// skiOf returns the certificate's subjectKeyIdentifier for the CMP senderKID. If
// the certificate carries an SKI extension it is used directly; otherwise the
// SHA-256-truncated key identifier (RFC 7093 method) is derived from the public
// key so senderKID is always populated. Returns nil only if the public key cannot
// be marshaled (the caller then omits the optional field).
func skiOf(cert *x509.Certificate) []byte {
	if len(cert.SubjectKeyId) > 0 {
		return cert.SubjectKeyId
	}
	pkDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(pkDER)
	return sum[:20]
}

func generalNameDirectory(name pkix.Name) (asn1.RawValue, error) {
	rdn := name.ToRDNSequence()
	inner, err := asn1.Marshal(rdn)
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("cmp: encode GeneralName: %w", err)
	}
	// GeneralName directoryName [4] EXPLICIT Name.
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: inner}, nil
}

func protectionAlgFor(key stdcrypto.Signer) (pkix.AlgorithmIdentifier, error) {
	switch key.Public().(type) {
	case *rsa.PublicKey:
		return pkix.AlgorithmIdentifier{Algorithm: oidSigRSASHA256}, nil
	case *ecdsa.PublicKey:
		return pkix.AlgorithmIdentifier{Algorithm: oidSigECDSASHA256}, nil
	default:
		return pkix.AlgorithmIdentifier{}, errors.New("cmp: unsupported protection key type")
	}
}

func signProtectedPart(header cmpHeader, body asn1.RawValue, signer stdcrypto.Signer) (asn1.BitString, error) {
	ppDER, err := asn1.Marshal(cmpProtectedPart{Header: header, Body: body})
	if err != nil {
		return asn1.BitString{}, fmt.Errorf("cmp: marshal ProtectedPart: %w", err)
	}
	h := sha256.Sum256(ppDER)
	sig, err := signer.Sign(rand.Reader, h[:], stdcrypto.SHA256)
	if err != nil {
		return asn1.BitString{}, fmt.Errorf("cmp: sign ProtectedPart: %w", err)
	}
	return asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}, nil
}

func verifyProtection(header cmpHeader, body asn1.RawValue, prot asn1.BitString, signerCert *x509.Certificate) error {
	ppDER, err := asn1.Marshal(cmpProtectedPart{Header: header, Body: body})
	if err != nil {
		return fmt.Errorf("cmp: re-marshal ProtectedPart: %w", err)
	}
	h := sha256.Sum256(ppDER)
	switch pk := signerCert.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pk, stdcrypto.SHA256, h[:], prot.Bytes)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pk, h[:], prot.Bytes) {
			return errors.New("cmp: ECDSA protection signature invalid")
		}
		return nil
	default:
		return errors.New("cmp: unsupported protection public key")
	}
}

// verifyCMPProtectionIdentity chains the certificate that protected a PKIMessage
// to one of the pre-parsed anchors. Intermediates may accompany it in extraCerts
// and are inherently per-message; anchors may not come from the message and are
// parsed once at construction (E3/V33).
func verifyCMPProtectionIdentity(signerCert *x509.Certificate, extra []asn1.RawValue, anchors *CMPTrustAnchors) ([]*x509.Certificate, error) {
	roots := anchors.roots
	intermediates := x509.NewCertPool()
	for _, raw := range extra {
		if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
			if err := ValidateUntrustedPublicKey(cert.PublicKey); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrCMPProtectionRejected, err)
			}
			intermediates.AddCert(cert)
		}
	}
	chains, err := signerCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) && len(extra) == 0 && !selfIssued(signerCert) {
			return nil, fmt.Errorf("%w: %w: %v", ErrCMPProtectionRejected, ErrCMPIncompleteChain, err)
		}
		return nil, fmt.Errorf("%w: does not chain to a configured trust anchor: %v", ErrCMPProtectionRejected, err)
	}
	return chains[0], nil
}

// selfIssued reports whether a certificate names itself as its issuer, so no
// other certificate could complete its path.
func selfIssued(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject)
}
