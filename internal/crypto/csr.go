// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// CertificateRequestTemplate is a backend-agnostic PKCS#10 CSR template so
// callers never touch crypto/x509 directly (AN-3).
type CertificateRequestTemplate struct {
	CommonName string
	// Organization and OrganizationalUnit let callers construct signed CSR
	// subjects for interoperability; the issuing profile must authorize every
	// requested RDN before a leaf can be minted.
	Organization       []string
	OrganizationalUnit []string
	DNSNames           []string
	IPAddresses        []net.IP
	EmailAddresses     []string
	URIs               []string
	// SmtpUTF8Mailboxes are mailboxes whose local part has non-ASCII
	// characters, requested as SmtpUTF8Mailbox otherNames (RFC 9598; P15-L4).
	SmtpUTF8Mailboxes []string
	RequestedEKUs     []string
	// ChallengePassword is the PKCS#9 SCEP challengePassword attribute. It is used
	// only for client-side SCEP request construction and tests; server-side
	// validation still extracts the attribute from the signed CSR bytes.
	ChallengePassword []byte
	// ESTChannelBinding carries the EST tls-server-end-point channel-binding value
	// as a signed CSR attribute. It is used by EST clients/protocol tests so the
	// protocol package never imports crypto/x509 or ASN.1 directly (AN-3).
	ESTChannelBinding []byte
	// ExtraExtensions are CSR extension requests already DER-encoded by a helper
	// inside the crypto boundary. They let protocol-specific request proofs travel
	// in PKCS#10 without callers importing crypto/x509.
	ExtraExtensions []CertificateExtension
}

// CreateCertificateRequest builds and signs a CSR using signer. The private key
// is used only through the DigestSigner interface, so signer may be remote
// (for example the isolated signing service reached over UDS).
func CreateCertificateRequest(tmpl CertificateRequestTemplate, signer DigestSigner) ([]byte, error) {
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, err
	}
	req := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: tmpl.CommonName, Organization: tmpl.Organization, OrganizationalUnit: tmpl.OrganizationalUnit},
		DNSNames:       tmpl.DNSNames,
		IPAddresses:    tmpl.IPAddresses,
		EmailAddresses: tmpl.EmailAddresses,
	}
	if len(tmpl.URIs) > 0 {
		uris := make([]*url.URL, 0, len(tmpl.URIs))
		for _, raw := range tmpl.URIs {
			uri, err := url.Parse(raw)
			if err != nil {
				return nil, fmt.Errorf("crypto: parse CSR URI SAN %q: %w", raw, err)
			}
			uris = append(uris, uri)
		}
		req.URIs = uris
	}
	if len(tmpl.ChallengePassword) > 0 {
		req.Attributes = append(req.Attributes, pkix.AttributeTypeAndValueSET{ //nolint:staticcheck // PKCS#9 challengePassword is a CSR attribute, not an extension; x509 exposes no non-deprecated template field for it.
			Type: oidChallengePassword,
			Value: [][]pkix.AttributeTypeAndValue{{
				{Type: oidChallengePassword, Value: asn1.RawValue{
					Class: asn1.ClassUniversal,
					Tag:   asn1.TagUTF8String,
					Bytes: append([]byte(nil), tmpl.ChallengePassword...),
				}},
			}},
		})
	}
	if len(tmpl.ESTChannelBinding) > 0 {
		if err := appendESTChannelBindingAttribute(req, tmpl.ESTChannelBinding); err != nil {
			return nil, err
		}
	}
	if len(tmpl.RequestedEKUs) > 0 {
		ext, err := marshalExtKeyUsageExtension(tmpl.RequestedEKUs)
		if err != nil {
			return nil, err
		}
		req.ExtraExtensions = append(req.ExtraExtensions, ext)
	}
	if len(tmpl.ExtraExtensions) > 0 {
		exts, err := x509Extensions(tmpl.ExtraExtensions)
		if err != nil {
			return nil, err
		}
		req.ExtraExtensions = append(req.ExtraExtensions, exts...)
	}
	if len(tmpl.SmtpUTF8Mailboxes) > 0 {
		// The x509 encoder writes no otherName; this subjectAltName carries
		// every name, so the encoder writes none of its own.
		san, err := subjectAltNameWithMailboxes(tmpl.CommonName == "", req.DNSNames, req.EmailAddresses, req.IPAddresses, req.URIs, tmpl.SmtpUTF8Mailboxes)
		if err != nil {
			return nil, err
		}
		req.ExtraExtensions = append(req.ExtraExtensions, san)
	}
	return x509.CreateCertificateRequest(rand.Reader, req, adapter)
}

// VerifyCertificateRequest parses a CSR and checks its self-signature.
func VerifyCertificateRequest(der []byte) error {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return err
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return err
	}
	return csr.CheckSignature()
}

// CSRInfo is the backend-agnostic view of a CSR a caller needs to validate it
// against a certificate profile (S8.1), so profile enforcement never imports
// crypto/x509 (AN-3).
type CSRInfo struct {
	identity     enrollmentIdentity // complete signed name fields, including names outside the profile view
	KeyAlgorithm string             // "RSA" | "ECDSA" | "Ed25519"
	KeyBits      int                // RSA modulus bits, ECDSA curve bits, or 256 for Ed25519
	SPKISHA256   string             // SHA-256 of the signed CSR's SubjectPublicKeyInfo DER
	DNSNames     []string           // SAN dNSNames in the request
	IPAddresses  []string           // SAN iPAddresses in the request, string form
	// EmailAddresses are the request's mailboxes: its SAN rfc822Names and,
	// since P15-L4, its SmtpUTF8Mailboxes, which a profile polices alike (RFC
	// 9598 §6).
	EmailAddresses []string
	// SmtpUTF8Mailboxes are the SAN SmtpUTF8Mailbox otherNames alone.
	SmtpUTF8Mailboxes []string
	URIs              []string // SAN uniformResourceIdentifiers in the request
	CommonName        string
	RequestedEKUs     []string // EKUs requested in the CSR's extensionRequest, if any
}

func validateCSRIdentifierNames(info CSRInfo) error {
	valid := func(value string, maxBytes int) bool {
		if len(value) > maxBytes || !utf8.ValidString(value) {
			return false
		}
		for _, r := range value {
			if unicode.IsControl(r) {
				return false
			}
		}
		return true
	}
	if !valid(info.CommonName, 256) {
		return errors.New("crypto: common name has an invalid length or control character")
	}
	for _, mailbox := range info.EmailAddresses {
		if !valid(mailbox, 320) {
			return errors.New("crypto: email name has an invalid length or control character")
		}
	}
	return nil
}

// CheckExternalProfileSubject verifies the complete signed subject before the
// external issuer receives the CSR. A profile's name rules cover identifiers;
// no profile field currently authorizes additional distinguished-name attributes.
func (info CSRInfo) CheckExternalProfileSubject(authorizedDNS []string) error {
	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(info.identity.subject, &subject); err != nil || len(rest) != 0 {
		return errors.New("crypto: invalid certificate request subject")
	}
	if len(subject) == 0 {
		if info.CommonName != "" {
			return errors.New("crypto: inspected common name differs from the empty signed subject")
		}
		return nil
	}
	if len(subject) != 1 || len(subject[0]) != 1 || !subject[0][0].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) || info.CommonName == "" {
		return errors.New("crypto: external issuance profile does not authorize additional subject attributes")
	}
	if signedCN, ok := subject[0][0].Value.(string); !ok || signedCN != info.CommonName {
		return errors.New("crypto: inspected common name differs from the signed subject")
	}
	for _, dns := range authorizedDNS {
		if strings.EqualFold(strings.TrimSuffix(dns, "."), strings.TrimSuffix(info.CommonName, ".")) {
			return nil
		}
	}
	for _, names := range [][]string{info.IPAddresses, info.EmailAddresses, info.URIs} {
		if slices.Contains(names, info.CommonName) {
			return nil
		}
	}
	return errors.New("crypto: common name is outside the profile-checked identifiers")
}

// CheckExternalProfileSANs rejects GeneralName forms this profile cannot
// inspect. A permissive or suffix-only rule is not authority to forward an
// opaque UPN, directoryName or registeredID to a supply-in-request CA.
func (info CSRInfo) CheckExternalProfileSANs() error {
	return checkExternalProfileSANs(info.identity.san)
}

func checkExternalProfileSANs(der []byte) error {
	if len(der) == 0 {
		return nil
	}
	var names []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &names); err != nil || len(rest) != 0 || len(names) == 0 {
		return errors.New("crypto: external profile cannot inspect the subjectAltName")
	}
	for _, name := range names {
		if name.Class != asn1.ClassContextSpecific {
			return errors.New("crypto: external profile cannot inspect this subjectAltName form")
		}
		switch name.Tag {
		case 1, 2, 6, 7: // rfc822Name, dNSName, URI, IP
			if name.IsCompound {
				return errors.New("crypto: external profile cannot inspect this subjectAltName form")
			}
		case 0: // only the SmtpUTF8Mailbox otherName is modeled
			if !name.IsCompound {
				return errors.New("crypto: external profile cannot inspect this otherName")
			}
			var oid asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(name.Bytes, &oid); err != nil || !oid.Equal(certinfo.OIDSmtpUTF8Mailbox) {
				return errors.New("crypto: external profile cannot inspect this otherName")
			}
		default:
			return errors.New("crypto: external profile cannot inspect this subjectAltName form")
		}
	}
	if _, err := certinfo.SmtpUTF8Mailboxes([]pkix.Extension{{Id: oidSubjectAltNameExt, Value: der}}); err != nil {
		return errors.New("crypto: external profile cannot inspect the subjectAltName")
	}
	return nil
}

// CheckExternalCertificateSubject binds the name an upstream CA returned to
// the identifiers in the held request. An external issuer may add its own
// subject attributes, but a profile-bound caller must not receive that leaf.
func CheckExternalCertificateSubject(raw []byte, dns, ips, emails, uris []string) error {
	der, err := certinfo.LeafDER(raw)
	if err != nil {
		return errors.New("crypto: invalid external CA certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("crypto: invalid external CA certificate")
	}
	if err := checkExternalProfileSANs(enrollmentSANExtension(cert.Extensions)); err != nil {
		return err
	}
	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawSubject, &subject); err != nil || len(rest) != 0 {
		return errors.New("crypto: invalid external CA certificate subject")
	}
	if len(subject) == 0 {
		return nil
	}
	if len(subject) != 1 || len(subject[0]) != 1 || !subject[0][0].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) || cert.Subject.CommonName == "" {
		return errors.New("crypto: external CA certificate has unauthorized subject attributes")
	}
	for _, name := range dns {
		if strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(cert.Subject.CommonName, ".")) {
			return nil
		}
	}
	for _, names := range [][]string{ips, emails, uris} {
		if slices.Contains(names, cert.Subject.CommonName) {
			return nil
		}
	}
	return errors.New("crypto: external CA certificate common name is outside the held request")
}

// CSRIdentifiers are the names a PKCS#10 asks to have certified. It is a
// deliberately narrow type: it carries no key material and no proof that the
// requester holds the private key.
type CSRIdentifiers struct {
	DNSNames       []string
	IPAddresses    []string
	EmailAddresses []string // rfc822Names
	// SmtpUTF8Mailboxes are the SmtpUTF8Mailbox otherNames (P15-L4).
	SmtpUTF8Mailboxes []string
	URIs              []string
	CommonName        string
}

// CSRRequestedIdentifiers returns the identifiers a CSR requests WITHOUT
// verifying its proof-of-possession.
//
// That omission is the point, not an oversight. Two independent questions hang
// off a finalize CSR:
//
//  1. "does the requester hold this key?" — proof-of-possession, which the
//     licensed issuer owns because it must handle subject algorithms the core
//     toolchain cannot parse; and
//  2. "is the requester allowed to be certified for THESE names?" —
//     authorization, which is a set comparison against what the caller already
//     proved control of.
//
// Conflating them is how RFC 8555 §7.4's identifier cross-check went missing:
// InspectCSR verifies the signature, so a caller that only needed the names had
// to either skip the check or reject CSRs the licensed seam exists to accept.
// This function answers question 2 alone. Never use it as evidence of
// possession.
func CSRRequestedIdentifiers(der []byte) (CSRIdentifiers, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return CSRIdentifiers{}, err
	}
	mailboxes, err := certinfo.SmtpUTF8Mailboxes(csr.Extensions)
	if err != nil {
		return CSRIdentifiers{}, err
	}
	return CSRIdentifiers{
		DNSNames:          append([]string(nil), csr.DNSNames...),
		IPAddresses:       ipStrings(csr.IPAddresses),
		EmailAddresses:    append([]string(nil), csr.EmailAddresses...),
		SmtpUTF8Mailboxes: mailboxes,
		URIs:              uriStrings(csr.URIs),
		CommonName:        csr.Subject.CommonName,
	}, nil
}

// CSRKeyUsageRequest is the key usage a CSR asks for in its extensionRequest
// (RFC 2985), grouped the way S/MIME issuance needs it (RFC 8823 §3.3).
type CSRKeyUsageRequest struct {
	// Present reports whether the CSR asks for a key usage at all.
	Present bool
	// DigitalSignature and ContentCommitment (nonRepudiation) are the signing bits.
	DigitalSignature  bool
	ContentCommitment bool
	// Other is any other bit: an encryption or key-agreement usage, or a
	// certificate- or CRL-signing usage.
	Other bool
}

var oidExtensionKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// KeyUsageRequestExtension is a critical key-usage extension for a CSR's
// extensionRequest (CertificateRequestTemplate.ExtraExtensions): bit 0
// digitalSignature, bit 1 nonRepudiation, bit 2 keyEncipherment. An S/MIME
// client asks for a signing-only certificate with the first two (RFC 8823
// §3.3).
func KeyUsageRequestExtension(digitalSignature, nonRepudiation, keyEncipherment bool) (CertificateExtension, error) {
	var b byte
	length := 0
	for i, set := range []bool{digitalSignature, nonRepudiation, keyEncipherment} {
		if set {
			b |= 0x80 >> uint(i)
			length = i + 1
		}
	}
	if length == 0 {
		return CertificateExtension{}, fmt.Errorf("crypto: a key usage extension needs at least one bit")
	}
	value, err := asn1.Marshal(asn1.BitString{Bytes: []byte{b}, BitLength: length})
	if err != nil {
		return CertificateExtension{}, err
	}
	return CertificateExtension{OID: oidExtensionKeyUsage.String(), Critical: true, Value: value}, nil
}

// CSRRequestedKeyUsage returns the key usage a CSR requests, WITHOUT verifying
// its proof-of-possession (see CSRRequestedIdentifiers). A key usage requested
// twice, or one that does not parse, is an error.
func CSRRequestedKeyUsage(der []byte) (CSRKeyUsageRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return CSRKeyUsageRequest{}, err
	}
	var out CSRKeyUsageRequest
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidExtensionKeyUsage) {
			continue
		}
		if out.Present {
			return CSRKeyUsageRequest{}, fmt.Errorf("crypto: the CSR requests key usage twice")
		}
		var bits asn1.BitString
		rest, err := asn1.Unmarshal(ext.Value, &bits)
		if err != nil || len(rest) != 0 {
			return CSRKeyUsageRequest{}, fmt.Errorf("crypto: the CSR's key usage does not parse")
		}
		out.Present = true
		for i := 0; i < bits.BitLength; i++ {
			if bits.At(i) == 0 {
				continue
			}
			switch i {
			case 0:
				out.DigitalSignature = true
			case 1:
				out.ContentCommitment = true
			default:
				out.Other = true
			}
		}
	}
	return out, nil
}

// InspectCSR parses a CSR (verifying its self-signature) and returns the
// profile-relevant attributes of its public key and subject. It is the single
// inspection seam used by profile validation.
func InspectCSR(der []byte) (CSRInfo, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return CSRInfo{}, err
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return CSRInfo{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return CSRInfo{}, err
	}
	mailboxes, err := certinfo.SmtpUTF8Mailboxes(csr.Extensions)
	if err != nil {
		return CSRInfo{}, err
	}
	info := CSRInfo{
		identity:          enrollmentIdentityFromCSR(csr),
		SPKISHA256:        SHA256Hex(csr.RawSubjectPublicKeyInfo),
		DNSNames:          csr.DNSNames,
		IPAddresses:       ipStrings(csr.IPAddresses),
		EmailAddresses:    append(append([]string(nil), csr.EmailAddresses...), mailboxes...),
		SmtpUTF8Mailboxes: mailboxes,
		URIs:              uriStrings(csr.URIs),
		CommonName:        csr.Subject.CommonName,
	}
	if err := validateCSRIdentifierNames(info); err != nil {
		return CSRInfo{}, err
	}
	ekus, err := extKeyUsageNamesFromExtensions(csr.Extensions)
	if err != nil {
		return CSRInfo{}, err
	}
	info.RequestedEKUs = ekus
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyAlgorithm, info.KeyBits = "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		info.KeyAlgorithm, info.KeyBits = "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		info.KeyAlgorithm, info.KeyBits = "Ed25519", 256
	default:
		info.KeyAlgorithm = "unknown"
	}
	return info, nil
}

func ipStrings(in []net.IP) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, ip := range in {
		out = append(out, ip.String())
	}
	return out
}

func uriStrings(in []*url.URL) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, u := range in {
		out = append(out, u.String())
	}
	return out
}

// x509Signer adapts a DigestSigner to the standard library's crypto.Signer so a
// (possibly remote) key can drive x509.CreateCertificateRequest. It lives inside
// the AN-3 boundary precisely so callers don't need crypto/x509.
type x509Signer struct {
	inner DigestSigner
	pub   crypto.PublicKey
	isRSA bool
}

func newX509Signer(inner DigestSigner) (*x509Signer, error) {
	pub, err := x509.ParsePKIXPublicKey(inner.Public().DER)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	_, isRSA := pub.(*rsa.PublicKey)
	return &x509Signer{inner: inner, pub: pub, isRSA: isRSA}, nil
}

func (a *x509Signer) Public() crypto.PublicKey { return a.pub }

func (a *x509Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	h, err := hashFromCrypto(opts.HashFunc())
	if err != nil {
		return nil, err
	}
	sopts := SignOptions{Hash: h}
	if a.isRSA {
		if _, ok := opts.(*rsa.PSSOptions); ok {
			sopts.RSAPadding = RSAPSS
		} else {
			sopts.RSAPadding = RSAPKCS1v15
		}
	}
	return a.inner.SignDigest(digest, sopts)
}

// SignMessage implements the standard library's crypto.MessageSigner, which
// the X.509 builders prefer over Sign: it hands this adapter the to-be-signed
// body, not only its digest. The body goes on to a signer whose approver wants
// to read it (M0012); the signature is over the same digest either way.
func (a *x509Signer) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	hashFunc := opts.HashFunc()
	if hashFunc == 0 || !hashFunc.Available() {
		return a.Sign(rand, msg, opts)
	}
	h, err := hashFromCrypto(hashFunc)
	if err != nil {
		return nil, err
	}
	hasher := hashFunc.New()
	_, _ = hasher.Write(msg)
	sopts := SignOptions{Hash: h}
	if a.isRSA {
		if _, ok := opts.(*rsa.PSSOptions); ok {
			sopts.RSAPadding = RSAPSS
		} else {
			sopts.RSAPadding = RSAPKCS1v15
		}
	}
	return SignDigestOfMessage(a.inner, msg, hasher.Sum(nil), sopts)
}

func hashFromCrypto(h crypto.Hash) (Hash, error) {
	switch h {
	case crypto.SHA256:
		return SHA256, nil
	case crypto.SHA384:
		return SHA384, nil
	case crypto.SHA512:
		return SHA512, nil
	default:
		return "", fmt.Errorf("unsupported hash %v", h)
	}
}
