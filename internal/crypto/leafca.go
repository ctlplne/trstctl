// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- SHA-1 only for RFC 5280 4.2.1.2 method-1 Subject Key Identifier derivation (CWE-328)
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// SelfSignedCACert creates a self-signed CA certificate whose signing key is the
// given DigestSigner. In production that signer is a key held inside the
// out-of-process signing service (AN-4): the raw private key never leaves the
// signer; only digests cross the boundary. The certificate is returned as DER.
func SelfSignedCACert(signer DigestSigner, commonName string, ttl time.Duration) ([]byte, error) {
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, adapter.Public(), adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: self-sign CA: %w", err)
	}
	return der, nil
}

// RenewSelfSignedCACert issues a self-signed CA certificate that runs for ttl from now
// and is otherwise the CA it renews: its key, its name and its constraints. Whatever the
// CA has signed verifies under either certificate, and a party that trusts the old one
// trusts no new key by accepting this one. It refuses a certificate of another key, and
// one that another CA signed.
func RenewSelfSignedCACert(signer DigestSigner, currentDER []byte, ttl time.Duration) ([]byte, error) {
	current, err := x509.ParseCertificate(currentDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse the CA certificate to renew: %w", err)
	}
	if err := SameSelfSignedCA(currentDER, currentDER); err != nil {
		return nil, err
	}
	public, err := x509.MarshalPKIXPublicKey(current.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal the CA key to renew: %w", err)
	}
	if !bytes.Equal(public, signer.Public().DER) {
		return nil, errors.New("crypto: the CA certificate to renew belongs to another key")
	}
	if len(current.UnhandledCriticalExtensions) > 0 {
		return nil, errors.New("crypto: the CA certificate to renew carries a constraint that a renewal would drop")
	}
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	next := *current
	next.SerialNumber, next.NotBefore, next.NotAfter = serial, IssuanceNotBefore(now), now.Add(ttl)
	next.SignatureAlgorithm, next.ExtraExtensions = x509.UnknownSignatureAlgorithm, nil
	if !next.NotAfter.After(current.NotAfter) {
		return nil, errors.New("crypto: the renewed CA certificate would not outlive the current one")
	}
	der, err := x509.CreateCertificate(rand.Reader, &next, &next, adapter.Public(), adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: renew self-signed CA: %w", err)
	}
	return der, SameSelfSignedCA(currentDER, der)
}

// SameSelfSignedCA reports whether other is a certificate of the self-signed CA in
// currentDER: the same key under the same name, signed by that key.
func SameSelfSignedCA(currentDER, otherDER []byte) error {
	current, err := x509.ParseCertificate(currentDER)
	if err != nil {
		return fmt.Errorf("crypto: parse CA certificate: %w", err)
	}
	other, err := x509.ParseCertificate(otherDER)
	if err != nil {
		return fmt.Errorf("crypto: parse CA certificate: %w", err)
	}
	for _, cert := range []*x509.Certificate{current, other} {
		if !cert.IsCA || !cert.BasicConstraintsValid || !bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.CheckSignatureFrom(cert) != nil {
			return errors.New("crypto: not a self-signed CA certificate")
		}
	}
	if !bytes.Equal(current.RawSubject, other.RawSubject) || !bytes.Equal(current.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
		return errors.New("crypto: the certificates belong to different CAs")
	}
	return nil
}

// IsSelfSignedCA reports whether the certificate in der is a root: a CA certificate that
// names itself as its issuer and verifies with its own key.
func IsSelfSignedCA(der []byte) bool {
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	pub, pure, err := purePublicKeyOfCertificate(cert)
	if err != nil {
		return false
	}
	if !pure {
		return cert.CheckSignatureFrom(cert) == nil
	}
	var outer signedObject
	rest, err := asn1.Unmarshal(der, &outer)
	return err == nil && len(rest) == 0 && verifyPureSigned(pub, outer, cert.RawTBSCertificate, cert.Signature) == nil
}

// SelfSignedTransportCert creates a self-signed end-entity certificate for a
// protocol transport identity (a SCEP/CMP registration authority, a SAML
// service provider's encryption key): it can receive key transport and sign
// protocol replies, and it cannot issue. CA is false and certSign is absent,
// so a relying party that installs it gains no issuer from it.
func SelfSignedTransportCert(signer DigestSigner, commonName string, ttl time.Duration) ([]byte, error) {
	adapter, err := newX509Signer(signer)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, adapter.Public(), adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: self-sign transport certificate: %w", err)
	}
	return der, nil
}

// TransportCertNeedsRenewal reports whether a stored transport identity should
// be replaced: it does not parse, it can issue (an identity minted before
// SelfSignedTransportCert), or it expires within margin of now.
func TransportCertNeedsRenewal(der []byte, now time.Time, margin time.Duration) bool {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return true
	}
	return cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign != 0 || !now.Add(margin).Before(cert.NotAfter)
}

// ProtocolRAUse is the single job of one protocol RA certificate (C0153,
// C0156). SCEP and CMP use three: one key only opens request envelopes, and two
// others only sign replies, so no key both decrypts and signs.
type ProtocolRAUse int

const (
	// ProtocolRAKeyTransport opens SCEP request envelopes: keyEncipherment only.
	ProtocolRAKeyTransport ProtocolRAUse = iota + 1
	// ProtocolRAReplySigning signs SCEP replies or protects CMP responses:
	// digitalSignature only.
	ProtocolRAReplySigning
)

func (u ProtocolRAUse) keyUsage() (x509.KeyUsage, error) {
	switch u {
	case ProtocolRAKeyTransport:
		return x509.KeyUsageKeyEncipherment, nil
	case ProtocolRAReplySigning:
		return x509.KeyUsageDigitalSignature, nil
	default:
		return 0, errors.New("crypto: unknown protocol RA use")
	}
}

// SignProtocolRACertFromCSR issues a protocol RA end-entity certificate under
// the issuing CA, whose key sits behind caSigner (in production the isolated
// signer, AN-4). The certificate cannot issue and carries exactly the one key
// usage of its use. Only the CSR's key and subject are taken; anything else it
// asks for is ignored. The result is verified against the CA before return.
func SignProtocolRACertFromCSR(caCertDER []byte, caSigner DigestSigner, csrDER []byte, use ProtocolRAUse, ttl time.Duration) ([]byte, error) {
	usage, err := use.keyUsage()
	if err != nil {
		return nil, err
	}
	if caSigner == nil {
		return nil, errors.New("crypto: the issuing CA signer is required")
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse protocol RA CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("crypto: protocol RA CSR signature: %w", err)
	}
	if use == ProtocolRAKeyTransport {
		if _, ok := csr.PublicKey.(*rsa.PublicKey); !ok {
			return nil, errors.New("crypto: a key-transport RA certificate needs an RSA key")
		}
	}
	adapter, err := newX509Signer(caSigner)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: csr.Subject.CommonName},
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
	}
	if len(caCert.SubjectKeyId) > 0 {
		leaf.AuthorityKeyId = caCert.SubjectKeyId
	}
	if !leaf.NotAfter.Before(caCert.NotAfter) {
		leaf.NotAfter = caCert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign protocol RA cert: %w", err)
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse issued protocol RA cert: %w", err)
	}
	if err := issued.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("crypto: issued protocol RA cert failed verification (signer misbehaved): %w", err)
	}
	return der, nil
}

// VerifyProtocolRAChain checks that a protocol RA certificate is acceptable
// under the CA chain that issued it, leaf issuer first and root last: the
// signatures, the validity dates, the path length and the name and extended
// key usage constraints of every CA on the way. A CA whose constraints refuse
// the certificate gives an error naming the constraint.
func VerifyProtocolRAChain(raDER []byte, issuerChainDER [][]byte, now time.Time) error {
	if len(issuerChainDER) == 0 {
		return errors.New("crypto: the issuing chain holds no certificate")
	}
	ra, err := x509.ParseCertificate(raDER)
	if err != nil {
		return fmt.Errorf("crypto: parse protocol RA certificate: %w", err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for i, der := range issuerChainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("crypto: parse issuing chain certificate %d: %w", i, err)
		}
		if i == len(issuerChainDER)-1 {
			roots.AddCert(cert)
		} else {
			inter.AddCert(cert)
		}
	}
	if _, err := ra.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("crypto: the issuing chain refuses the protocol RA certificate: %w", err)
	}
	return nil
}

// ProtocolRACertNeedsRenewal reports whether a stored protocol RA certificate
// must be replaced: it does not parse, the issuing CA did not sign it (a
// self-signed identity from before C0153, or one from a CA since replaced), it
// can issue, it carries any key usage but the one of its use, or it expires
// within margin of now.
func ProtocolRACertNeedsRenewal(der, caCertDER []byte, use ProtocolRAUse, now time.Time, margin time.Duration) bool {
	usage, err := use.keyUsage()
	if err != nil {
		return true
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return true
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return true
	}
	if cert.CheckSignatureFrom(caCert) != nil {
		return true
	}
	if cert.IsCA || cert.KeyUsage != usage {
		return true
	}
	return !now.Add(margin).Before(cert.NotAfter)
}

// LeafProfile carries the served issuing CA's RFC 5280 / CA-Browser-Forum profile
// for an end-entity certificate: the revocation pointers a relying party needs to
// check status, the issuer-certificate pointer for chain building, the policy OIDs
// the certificate is issued under, and the constraints the issuance must satisfy.
// It lives inside the crypto boundary (AN-3) so the issuance code never names
// crypto/x509. The zero value adds no extension and no configurable constraint;
// the reserved automatic-workload namespace is still protected. SignLeafFromCSR
// uses it, preserving legacy extension and validity defaults for callers that
// have no served revocation infrastructure (test/library CAs, breakglass, the
// protocol servers' own CAs). Even the zero profile omits unchecked CSR RDNs.
type LeafProfile struct {
	// Revocation + chain-building pointers (PKIGOV-001). Empty slices omit the
	// corresponding extension.
	CRLDistributionPoints []string // CDP URLs (CRL location)
	OCSPServers           []string // AIA OCSP responder URLs
	IssuingCertificateURL []string // AIA CA-issuers URLs (parent cert location)

	// CertificatePolicyOIDs are dotted OIDs placed in the certificatePolicies
	// extension (e.g. "2.23.140.1.2.1" for the CA/B domain-validated policy). Empty
	// omits the extension.
	CertificatePolicyOIDs []string

	// ExtraExtensions are non-core X.509 extensions already DER-encoded by another
	// crypto-boundary helper. They are covered by the certificate signature.
	ExtraExtensions []CertificateExtension

	// Constraints enforced before signing (PKIGOV-002). A request that exceeds them
	// is rejected with ErrLeafProfileViolation rather than signed. A completely
	// empty SAN policy keeps the legacy signer unconstrained; once any SAN policy is
	// present, each requested SAN type needs its own explicit allow-list.
	MaxValidity           time.Duration // full signed validity ceiling, including backdating; 0 = no ceiling
	AllowedKeyUsages      *KeyUsages    // when set, the leaf's key usages; nil keeps the default
	AllowedExtKeyUsage    []string      // EKU allow-list ("serverAuth","clientAuth",...); empty = default pair
	PermittedDNSSuffixes  []string      // DNS SAN suffixes; set to permit DNS SANs under a SAN policy
	PermittedIPCIDRs      []string      // IP SAN CIDR ranges; set to permit IP SANs under a SAN policy
	PermittedEmailDomains []string      // email SAN domains; set to permit rfc822Name SANs under a SAN policy
	PermittedURIPrefixes  []string      // URI SAN prefixes; set to permit URI SANs under a SAN policy
	// EnforceBoundSubject refuses CSR subject attributes other than one common
	// name that matches an authorized identifier. Served issuers set this even
	// when they have no SAN profile. A SAN allow-list also enables it.
	EnforceBoundSubject bool `json:"EnforceBoundSubject,omitempty"`
	// AuthorizedSubjectNames are names checked by the issuing protocol or
	// enrollment binding outside the CSR's SAN list (for example a legacy
	// protocol's CN-only request). Never fill this from an unchecked CSR.
	AuthorizedSubjectNames []string `json:"AuthorizedSubjectNames,omitempty"`

	// RefuseTimeStamping refuses a timeStamping leaf (CR-052). The platform's
	// issuing CA sets it: its own TSA certificate, minted separately, anchors
	// trstctl's audit trail, and the TSA verifier trusts a timeStamping end
	// entity of that CA, so no profile may give a leaf of it that usage. It is
	// not part of a retained leaf template's encoding (json:"-"): the served
	// choke points always set it, and a template retained before it existed
	// must still match on retry.
	RefuseTimeStamping bool `json:"-"`

	// ClampTTLToIssuer bounds the leaf's TTL by the issuing CA's own remaining
	// lifetime, using the CA certificate this signer already parses — one parse
	// per issuance instead of a separate pre-flight Inspect (AUD-201 follow-up
	// E2/V34). A requested TTL of zero (or one beyond the issuer's expiry)
	// becomes the issuer's remaining window; an EXPIRED issuer is a profile
	// violation, because a leaf it signs could never verify. Off by default so
	// callers that manage validity themselves keep their exact semantics.
	ClampTTLToIssuer bool

	// MinRSABits and MinECBits are the subject-key size floors a bound
	// certificate profile sets. Zero means the platform floor (RSA 2048, a
	// 256-bit curve), which applies on every signing path (C0460).
	MinRSABits int `json:"MinRSABits,omitempty"`
	MinECBits  int `json:"MinECBits,omitempty"`
}

// KeyUsages is the backend-agnostic set of X.509 key-usage bits a leaf may carry,
// so a profile can pin them without the caller importing crypto/x509 (AN-3).
type KeyUsages struct {
	DigitalSignature bool
	KeyEncipherment  bool
	KeyAgreement     bool
	DataEncipherment bool
}

// ErrLeafProfileViolation is returned when a CSR/TTL violates the bound
// LeafProfile (PKIGOV-002): the request is rejected before any signature, so an
// out-of-profile certificate is never minted.
type leafProfileError struct{ msg string }

func (e *leafProfileError) Error() string { return "crypto: leaf profile violation: " + e.msg }

// IsLeafProfileViolation reports whether err is a leaf-profile rejection, letting
// the served issuance path map it to a profile-deny decision without importing
// crypto internals.
func IsLeafProfileViolation(err error) bool {
	var le *leafProfileError
	return asErr(err, &le)
}

// leafValidityError preserves the broader profile rejection while identifying
// the exact constraint for callers that must not classify error prose.
type leafValidityError struct{ *leafProfileError }

func (e *leafValidityError) Unwrap() error { return e.leafProfileError }

// IsLeafValidityViolation reports a typed profile-validity refusal, including
// one wrapped by the issuance path. Other profile constraints do not match.
func IsLeafValidityViolation(err error) bool {
	var le *leafValidityError
	return asErr(err, &le)
}

// SignLeafFromCSR validates a CSR and signs an end-entity certificate with the CA
// key (a DigestSigner). It then VERIFIES the issued certificate against the CA
// before returning it: a signer that returns a signature which does not verify
// causes issuance to fail closed rather than emit an unverifiable certificate.
//
// It always sets the leaf's Subject Key Identifier (derived from the subject
// public key, RFC 5280 §4.2.1.2 method 1) so the certificate is chain-buildable;
// the Authority Key Identifier is filled from the issuing CA automatically. It
// adds no revocation pointers or policies — callers that serve revocation use
// SignLeafFromCSRWithProfile with a populated LeafProfile (PKIGOV-001).
func SignLeafFromCSR(caCertDER []byte, caSigner DigestSigner, csrDER []byte, ttl time.Duration) ([]byte, error) {
	return SignLeafFromCSRWithProfile(caCertDER, caSigner, csrDER, ttl, LeafProfile{})
}

// SignLeafFromCSRWithProfile is SignLeafFromCSR with an explicit issuing profile
// (PKIGOV-001/002). Before signing it enforces the profile's constraints — the
// validity ceiling, the EKU allow-list, and the DNS/IP/email/URI SAN constraints
// — and rejects an out-of-profile request with a leafProfileError (see
// IsLeafProfileViolation). On the issued certificate it stamps the Subject Key
// Identifier; all permitted SANs from the CSR; and, from the profile, the CRL
// distribution points, the AIA OCSP and CA-issuers URLs, the certificatePolicies,
// and the configured key usages — the RFC 5280 / BR fields the served leaf
// previously omitted. The issued certificate is verified against the CA before
// return (fail closed).
func SignLeafFromCSRWithProfile(caCertDER []byte, caSigner DigestSigner, csrDER []byte, ttl time.Duration, prof LeafProfile) ([]byte, error) {
	issued, err := SignLeafFromCSRWithValidity(caCertDER, caSigner, csrDER, ttl, prof)
	return issued.DER, err
}

// IssuedLeaf retains the clock value used to construct this signed leaf's
// validity. ValidityAnchor is neither its backdated NotBefore nor the time an
// inventory later observed it. Existing callers that need only DER can continue
// using SignLeafFromCSRWithProfile.
type IssuedLeaf struct {
	DER            []byte
	ValidityAnchor time.Time
}

// SignLeafFromCSRWithValidity returns the same verified certificate plus its
// actual validity anchor. No private key material crosses the signing boundary.
func SignLeafFromCSRWithValidity(caCertDER []byte, caSigner DigestSigner, csrDER []byte, ttl time.Duration, prof LeafProfile) (IssuedLeaf, error) {
	return signLeafFromCSRWithPreparation(caCertDER, caSigner, csrDER, ttl, prof, nil)
}

// EvaluateLeafRequest makes every check SignLeafFromCSRWithProfile makes
// before it signs: the issuer's remaining lifetime when the profile clamps to
// it, the CSR's signature, the weak-key refusal and the profile's constraints.
// It signs nothing and returns the TTL a signing would use (A195), so an
// approver can decide on exactly the rules the CA will apply.
func EvaluateLeafRequest(caCertDER, csrDER []byte, ttl time.Duration, prof LeafProfile) (time.Duration, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return 0, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	_, effective, err := checkLeafRequest(caCert, csrDER, ttl, prof, nil)
	return effective, err
}

// ClampLeafTTLToIssuer returns the TTL a profile that clamps to its issuer
// would sign for caCertDER: ttl, or the issuer's remaining lifetime when ttl
// is zero or longer. An expired issuer is a profile violation.
func ClampLeafTTLToIssuer(caCertDER []byte, ttl time.Duration) (time.Duration, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return 0, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	return clampLeafTTL(caCert, ttl, nil)
}

func clampLeafTTL(caCert *x509.Certificate, ttl time.Duration, prepared *LeafPreparation) (time.Duration, error) {
	remaining := time.Until(caCert.NotAfter)
	if remaining <= 0 {
		return 0, &leafProfileError{fmt.Sprintf("issuing CA expired at %s; it cannot vouch for a new leaf",
			caCert.NotAfter.UTC().Format(time.RFC3339))}
	}
	if prepared != nil {
		remaining = caCert.NotAfter.Sub(prepared.ValidityAnchor)
		if remaining <= 0 {
			return 0, &leafProfileError{"retained leaf validity starts after issuer expiry"}
		}
	}
	if ttl <= 0 || ttl > remaining {
		ttl = remaining
	}
	return ttl, nil
}

// checkLeafRequest is the part of signing that decides: it returns the parsed
// CSR and the effective TTL, or the refusal. Signing and evaluation share it,
// so an approver can never approve what the CA would refuse.
func checkLeafRequest(caCert *x509.Certificate, csrDER []byte, ttl time.Duration, prof LeafProfile, prepared *LeafPreparation) (*x509.CertificateRequest, time.Duration, error) {
	if prof.ClampTTLToIssuer {
		// Clamp BEFORE profile enforcement, matching the order the served
		// hierarchy always used (clamp first, then constraints see the
		// effective TTL). The issuer certificate is already in hand here, so
		// the clamp costs nothing extra.
		clamped, err := clampLeafTTL(caCert, ttl, prepared)
		if err != nil {
			return nil, 0, err
		}
		ttl = clamped
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, 0, fmt.Errorf("crypto: parse CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, 0, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, 0, fmt.Errorf("crypto: CSR signature: %w", err)
	}
	// A subject key that fails a structural weak-key check is refused before
	// anything is signed, naming the check (owner decision, batch 11).
	if err := RefuseWeakSubjectKey(csr.RawSubjectPublicKeyInfo); err != nil {
		return nil, 0, newSubjectKeyRefusal(err)
	}
	if err := refuseSubjectKeyBelowFloor(csr.RawSubjectPublicKeyInfo, prof); err != nil {
		return nil, 0, newSubjectKeyRefusal(err)
	}
	// Enforce the profile's constraints before signing (PKIGOV-002): an
	// out-of-profile request is rejected, never minted.
	if err := enforceLeafProfile(csr, ttl, prof); err != nil {
		return nil, 0, err
	}
	// The issuer's own name constraints bind regardless of the profile: an empty
	// profile list must never turn them off (C0555).
	serverAuth := len(prof.AllowedExtKeyUsage) == 0 || containsString(prof.AllowedExtKeyUsage, "serverAuth")
	if err := checkIssuerNameConstraints(caCert, csr, serverAuth); err != nil {
		return nil, 0, err
	}
	return csr, ttl, nil
}

func signLeafFromCSRWithPreparation(caCertDER []byte, caSigner DigestSigner, csrDER []byte, ttl time.Duration, prof LeafProfile, prepared *LeafPreparation) (IssuedLeaf, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return IssuedLeaf{}, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	csr, ttl, err := checkLeafRequest(caCert, csrDER, ttl, prof, prepared)
	if err != nil {
		return IssuedLeaf{}, err
	}
	if _, pure := pureX509Signer(caSigner); pure {
		// An ML-DSA issuer signs through the opaque builder (RFC 9881); the
		// verified classical subject key rides along unchanged.
		info, err := InspectCSR(csrDER)
		if err != nil {
			return IssuedLeaf{}, err
		}
		return signOpaqueLeafWithPreparation(caCertDER, caSigner, OpaqueLeafRequest{
			Info: info, RawSubject: csr.RawSubject, SubjectPublicKeyInfoDER: csr.RawSubjectPublicKeyInfo,
		}, ttl, prof, prepared)
	}
	adapter, err := newX509Signer(caSigner)
	if err != nil {
		return IssuedLeaf{}, err
	}
	knownEKUs, customEKUs, err := leafExtKeyUsage(prof.AllowedExtKeyUsage, prof.RefuseTimeStamping)
	if err != nil {
		return IssuedLeaf{}, &leafProfileError{err.Error()}
	}
	var serial *big.Int
	if prepared != nil {
		serial, err = prepared.validatedSerial()
	} else {
		serial, err = randomSerial()
	}
	if err != nil {
		return IssuedLeaf{}, err
	}
	// Subject Key Identifier from the subject public key (RFC 5280 method 1) so the
	// leaf is chain-buildable even when the CA cert lacks one to copy.
	ski, err := subjectKeyID(csr.PublicKey)
	if err != nil {
		return IssuedLeaf{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if prepared != nil {
		now = prepared.ValidityAnchor.UTC()
	}
	notBefore, notAfter, err := leafValidityBounds(now, ttl, prof.MaxValidity)
	if err != nil {
		return IssuedLeaf{}, err
	}
	// Only the CN can enter a leaf. A served profile also verifies that CN
	// against authorized identifiers; other CSR RDNs are never issuer claims.
	subject := pkix.Name{CommonName: csr.Subject.CommonName}
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		EmailAddresses:        csr.EmailAddresses,
		URIs:                  csr.URIs,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              leafKeyUsageForProfile(prof),
		ExtKeyUsage:           knownEKUs,
		UnknownExtKeyUsage:    customEKUs,
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		// Revocation + chain-building pointers (PKIGOV-001).
		CRLDistributionPoints: prof.CRLDistributionPoints,
		OCSPServer:            prof.OCSPServers,
		IssuingCertificateURL: prof.IssuingCertificateURL,
	}
	if len(prof.ExtraExtensions) > 0 {
		extra, err := x509Extensions(prof.ExtraExtensions)
		if err != nil {
			return IssuedLeaf{}, err
		}
		leaf.ExtraExtensions = append(leaf.ExtraExtensions, extra...)
	}
	// P15-L4: an internationalized mailbox the CSR names as an SmtpUTF8Mailbox
	// (policed above with its rfc822Names) is written as one. The x509 encoder
	// writes no otherName, so this subjectAltName carries every name.
	mailboxes, err := certinfo.SmtpUTF8Mailboxes(csr.Extensions)
	if err != nil {
		return IssuedLeaf{}, fmt.Errorf("crypto: the CSR's subjectAltName: %w", err)
	}
	if len(mailboxes) > 0 {
		san, err := subjectAltNameWithMailboxes(len(subject.ToRDNSequence()) == 0, csr.DNSNames, csr.EmailAddresses, csr.IPAddresses, csr.URIs, mailboxes)
		if err != nil {
			return IssuedLeaf{}, err
		}
		leaf.ExtraExtensions = append(leaf.ExtraExtensions, san)
	}
	// Authority Key Identifier from the issuing CA's SKI (when it has one) so the
	// AKI is present and correct even though we set the leaf SKI ourselves.
	if len(caCert.SubjectKeyId) > 0 {
		leaf.AuthorityKeyId = caCert.SubjectKeyId
	}
	if len(prof.CertificatePolicyOIDs) > 0 {
		// Set both the deprecated PolicyIdentifiers (asn1.ObjectIdentifier) and the
		// Go 1.22+ Policies ([]x509.OID); CreateCertificate writes the
		// certificatePolicies extension from either, and setting both keeps the
		// extension present across Go versions.
		pols, err := policyOIDs(prof.CertificatePolicyOIDs)
		if err != nil {
			return IssuedLeaf{}, err
		}
		leaf.PolicyIdentifiers = pols
		modern, err := modernPolicyOIDs(prof.CertificatePolicyOIDs)
		if err != nil {
			return IssuedLeaf{}, err
		}
		leaf.Policies = modern
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, adapter)
	if err != nil {
		return IssuedLeaf{}, fmt.Errorf("crypto: sign leaf: %w", err)
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return IssuedLeaf{}, fmt.Errorf("crypto: parse issued leaf: %w", err)
	}
	if err := issued.CheckSignatureFrom(caCert); err != nil {
		return IssuedLeaf{}, fmt.Errorf("crypto: issued leaf failed verification (signer misbehaved): %w", err)
	}
	return IssuedLeaf{DER: der, ValidityAnchor: now.UTC()}, nil
}

// SignTimestampingCertFromCSR signs a TSA end-entity certificate from a CSR. The
// leaf has the exact RFC 3161 purpose OpenSSL expects: digitalSignature key usage
// and a CRITICAL extendedKeyUsage containing only id-kp-timeStamping. Keeping this
// constructor inside internal/crypto preserves AN-3 while giving the served TSA a
// stock-client-verifiable certificate.
func SignTimestampingCertFromCSR(caCertDER []byte, caSigner DigestSigner, csrDER []byte, ttl time.Duration) ([]byte, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse TSA CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("crypto: TSA CSR signature: %w", err)
	}
	adapter, err := newX509Signer(caSigner)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	eku, err := marshalExtKeyUsageExtension([]string{"timeStamping"})
	if err != nil {
		return nil, err
	}
	eku.Critical = true
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		ExtraExtensions:       []pkix.Extension{eku},
	}
	if len(caCert.SubjectKeyId) > 0 {
		leaf.AuthorityKeyId = caCert.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign TSA cert: %w", err)
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse issued TSA cert: %w", err)
	}
	if err := issued.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("crypto: issued TSA cert failed verification (signer misbehaved): %w", err)
	}
	return der, nil
}

// SignServerCertFromCSR signs a PKCS#10 CSR as a TLS SERVER certificate
// (ExtKeyUsageServerAuth) with the CA key behind a DigestSigner — in production a
// CA key held inside the out-of-process signer (AN-4). It covers the given DNS/IP
// SANs (hosts that parse as IPs become IPAddresses, the rest dNSNames). It is how
// the control plane mints its OWN agent-channel server certificate from the
// signer-held agent CA: the agent (which pins/trusts the agent CA) then verifies the
// channel, while the agent CA private key never enters the control plane. The issued
// certificate is verified against the CA before return (fail closed). The chain is
// leaf || CA (DER list), PEM-encoded.
func SignServerCertFromCSR(caCertDER []byte, caSigner DigestSigner, csrDER []byte, hosts []string, ttl time.Duration) ([]byte, error) {
	return SignServerCertFromCSRWithURIs(caCertDER, caSigner, csrDER, hosts, nil, ttl)
}

// SignServerCertFromCSRWithURIs is SignServerCertFromCSR with URI SANs too:
// an access gateway's serving certificate (A254) also names the gateway
// agent's SPIFFE ID, so a client verifies which agent it reached, not only
// the host.
func SignServerCertFromCSRWithURIs(caCertDER []byte, caSigner DigestSigner, csrDER []byte, hosts, uris []string, ttl time.Duration) ([]byte, error) {
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse CA cert: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse server CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("crypto: server CSR signature: %w", err)
	}
	adapter, err := newX509Signer(caSigner)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	var dnsNames []string
	var ipAddrs []net.IP
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
	}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" {
			return nil, fmt.Errorf("crypto: server cert URI SAN %q is not a URI", raw)
		}
		leaf.URIs = append(leaf.URIs, u)
	}
	if len(caCert.SubjectKeyId) > 0 {
		leaf.AuthorityKeyId = caCert.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign server cert: %w", err)
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse issued server cert: %w", err)
	}
	if err := issued.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("crypto: issued server cert failed verification (signer misbehaved): %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})...)
	return out, nil
}

// SignAgentClientCSR signs a PKCS#10 CSR as a short-lived agent mTLS CLIENT
// certificate (ExtKeyUsageClientAuth) with the CA key behind a DigestSigner —
// in production the agent CA key held inside the out-of-process signer (AN-4),
// so the raw CA private key never enters the control plane. It stamps the
// authorizing tenant into the certificate as the given SPIFFE URI SAN
// (spiffe://trstctl.example/tenant/<id>/agent/<cn>, built by the caller from the
// REDEEMED/PRESENTED tenant — never the CSR), so the mTLS consumer derives the
// tenant from the certificate, not a client-chosen field (WIRE-003/AN-1). It is
// the served agent-channel analog of mtls.SignClientCSRWithTenant, which signs
// with an in-process CA key; this routes through the signer instead.
//
// The common name still comes from the CSR subject (the agent identity), but the
// tenant SPIFFE SAN does not. The issued certificate is VERIFIED against the CA
// before return, so a signer that returns a non-verifying signature fails closed
// rather than yielding an unusable client cert. The returned chain is leaf || CA
// (DER list), suitable for the agent to adopt directly.
func SignAgentClientCSR(
	caCertDER []byte,
	caSigner DigestSigner,
	csrDER []byte,
	spiffeURI string,
	roleURIs []string,
	ttl time.Duration,
) ([]byte, error) {
	if strings.TrimSpace(spiffeURI) == "" {
		return nil, errors.New("crypto: refusing to sign agent client CSR without a tenant SPIFFE SAN")
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse agent CA cert: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse agent CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("crypto: agent CSR signature: %w", err)
	}
	if err := RefuseWeakSubjectKey(csr.RawSubjectPublicKeyInfo); err != nil {
		return nil, fmt.Errorf("crypto: agent CSR: %w", err)
	}
	uri, err := url.Parse(spiffeURI)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse agent tenant SPIFFE SAN: %w", err)
	}
	// Capability SANs (epic A2) are built by the caller from the GRANT — the
	// redeemed token, or the roles the presenting certificate already carries —
	// never from the CSR. An agent that could put a role in its own CSR would be
	// choosing its own capability, which is the whole thing this prevents.
	uris := []*url.URL{uri}
	for _, roleURI := range roleURIs {
		if strings.TrimSpace(roleURI) == "" {
			continue
		}
		parsed, perr := url.Parse(roleURI)
		if perr != nil {
			return nil, fmt.Errorf("crypto: parse agent role SAN: %w", perr)
		}
		uris = append(uris, parsed)
	}
	adapter, err := newX509Signer(caSigner)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: csr.Subject.CommonName},
		URIs:                  uris,
		NotBefore:             IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
	}
	if len(caCert.SubjectKeyId) > 0 {
		leaf.AuthorityKeyId = caCert.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, adapter)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign agent client cert: %w", err)
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse issued agent cert: %w", err)
	}
	if err := issued.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("crypto: issued agent cert failed verification (signer misbehaved): %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})...)
	return out, nil
}

// enforceLeafProfile rejects a request that exceeds the profile's constraints
// (PKIGOV-002). It is conservative: a completely empty SAN policy leaves SANs
// unconstrained for legacy callers, but once one SAN allow-list is present, every
// requested SAN type must have its own matching allow-list.
func enforceLeafProfile(csr *x509.CertificateRequest, ttl time.Duration, prof LeafProfile) error {
	mailboxes, err := certinfo.SmtpUTF8Mailboxes(csr.Extensions)
	if err != nil {
		return &leafProfileError{"the CSR's subjectAltName does not parse"}
	}
	return EnforceLeafProfileInfo(CSRInfo{
		identity:          enrollmentIdentityFromCSR(csr),
		DNSNames:          append([]string(nil), csr.DNSNames...),
		IPAddresses:       ipStrings(csr.IPAddresses),
		EmailAddresses:    append(append([]string(nil), csr.EmailAddresses...), mailboxes...),
		SmtpUTF8Mailboxes: mailboxes,
		URIs:              uriStrings(csr.URIs),
		CommonName:        csr.Subject.CommonName,
	}, ttl, prof)
}

// EnforceLeafProfileInfo applies the served leaf-profile constraints to a
// backend-agnostic CSR view. Opaque subject algorithms use this after their
// edition verifier authenticates the PKCS#10 signature; classical requests use
// the same implementation through enforceLeafProfile above.
func EnforceLeafProfileInfo(info CSRInfo, ttl time.Duration, prof LeafProfile) error {
	if err := validateCSRIdentifierNames(info); err != nil {
		return &leafProfileError{err.Error()}
	}
	// A permissive SAN profile is not authority to impersonate an automatically
	// attested workload. This gate is shared by classical and opaque licensed
	// subject algorithms and runs before either signing path. It cannot be
	// overridden by a profile allow-list or by disabling a workload feature.
	for _, uri := range info.URIs {
		if IsReservedWorkloadSPIFFEID(uri) {
			return &leafProfileError{"URI SAN claims the reserved trstctl workload namespace; use authenticated workload issuance"}
		}
	}
	if leafSubjectPolicyEnabled(prof) {
		var err error
		publisher := leafProfileCodeSigningOnly(prof)
		if publisher && len(prof.AuthorizedSubjectNames) > 0 {
			// A code-signing subject names the publisher, not a host: it is held
			// to the names the profile lists, never to a DNS name of the request.
			err = checkCodeSigningSubject(info, prof.AuthorizedSubjectNames)
		} else if len(info.identity.subject) > 0 {
			authorized := append(append([]string(nil), info.DNSNames...), prof.AuthorizedSubjectNames...)
			err = info.CheckExternalProfileSubject(authorized)
		} else if info.CommonName != "" && !leafSubjectNameAuthorized(info, prof.AuthorizedSubjectNames) {
			err = errors.New("common name is outside the profile-checked identifiers")
		}
		if err != nil && publisher && len(prof.AuthorizedSubjectNames) == 0 {
			err = fmt.Errorf("%w; a code-signing profile lists the publisher's name in allowed_subject_names", err)
		}
		if err != nil {
			return &leafProfileError{err.Error()}
		}
	}
	// ExtraExtensions is a non-core extension seam, not a second way to set
	// SANs or replace the policy fields already checked above. Compare parsed
	// OIDs so alternate spellings such as 2.5.29.017 cannot evade this gate.
	for _, ext := range prof.ExtraExtensions {
		oid, err := parseOID(ext.OID)
		if err != nil {
			return &leafProfileError{fmt.Sprintf("invalid extra extension OID: %v", err)}
		}
		switch oid.String() {
		case "2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.30", "2.5.29.31", "2.5.29.32", "2.5.29.35", "2.5.29.37", "1.3.6.1.5.5.7.1.1":
			return &leafProfileError{"extra extension cannot replace a core certificate policy field"}
		}
	}
	if prof.MaxValidity > 0 && ttl > prof.MaxValidity {
		return &leafValidityError{&leafProfileError{fmt.Sprintf("validity %s exceeds the profile ceiling %s", ttl, prof.MaxValidity)}}
	}
	sanPolicy := leafSANPolicyConfigured(prof)
	cidrs, err := parseLeafCIDRs(prof.PermittedIPCIDRs)
	if err != nil {
		return &leafProfileError{fmt.Sprintf("invalid permitted IP CIDR policy: %v", err)}
	}
	for _, name := range info.DNSNames {
		if len(prof.PermittedDNSSuffixes) == 0 {
			if sanPolicy {
				return &leafProfileError{fmt.Sprintf("DNS SAN %q is not permitted by this profile", name)}
			}
			continue
		}
		if !HostnameSyntaxOK(name) {
			return &leafProfileError{fmt.Sprintf("DNS SAN %q is not a valid hostname", name)}
		}
		if !dnsSuffixPermitted(name, prof.PermittedDNSSuffixes) {
			return &leafProfileError{fmt.Sprintf("DNS SAN %q is outside the permitted DNS suffixes %v", name, prof.PermittedDNSSuffixes)}
		}
	}
	for _, rawIP := range info.IPAddresses {
		ip := net.ParseIP(rawIP)
		if ip == nil {
			return &leafProfileError{fmt.Sprintf("IP SAN %q is malformed", rawIP)}
		}
		if len(prof.PermittedIPCIDRs) == 0 {
			if sanPolicy {
				return &leafProfileError{fmt.Sprintf("IP SAN %q is not permitted by this profile", ip.String())}
			}
			continue
		}
		if !ipInCIDRs(ip, cidrs) {
			return &leafProfileError{fmt.Sprintf("IP SAN %q is outside the permitted CIDRs %v", ip.String(), prof.PermittedIPCIDRs)}
		}
	}
	for _, email := range info.EmailAddresses {
		if len(prof.PermittedEmailDomains) == 0 {
			if sanPolicy {
				return &leafProfileError{fmt.Sprintf("email SAN %q is not permitted by this profile", email)}
			}
			continue
		}
		if !emailDomainPermitted(email, prof.PermittedEmailDomains) {
			return &leafProfileError{fmt.Sprintf("email SAN %q is outside the permitted email domains %v", email, prof.PermittedEmailDomains)}
		}
	}
	for _, raw := range info.URIs {
		if len(prof.PermittedURIPrefixes) == 0 {
			if sanPolicy {
				return &leafProfileError{fmt.Sprintf("URI SAN %q is not permitted by this profile", raw)}
			}
			continue
		}
		if !uriPrefixPermitted(raw, prof.PermittedURIPrefixes) {
			return &leafProfileError{fmt.Sprintf("URI SAN %q is outside the permitted URI prefixes %v", raw, prof.PermittedURIPrefixes)}
		}
	}
	return nil
}

// leafProfileCodeSigningOnly reports a profile that issues code-signing
// certificates and nothing that authenticates a server or a client.
func leafProfileCodeSigningOnly(prof LeafProfile) bool {
	return slices.Contains(prof.AllowedExtKeyUsage, "codeSigning") &&
		!slices.Contains(prof.AllowedExtKeyUsage, "serverAuth") &&
		!slices.Contains(prof.AllowedExtKeyUsage, "clientAuth")
}

// checkCodeSigningSubject holds the whole signed subject of a code-signing
// request to one common name that the profile lists.
func checkCodeSigningSubject(info CSRInfo, listed []string) error {
	if info.CommonName == "" {
		return errors.New("crypto: a code-signing request needs a common name that the profile lists in allowed_subject_names")
	}
	only := info
	only.IPAddresses, only.EmailAddresses, only.URIs = nil, nil, nil
	if len(info.identity.subject) > 0 {
		if err := only.CheckExternalProfileSubject(listed); err != nil {
			return errors.New(strings.Replace(err.Error(), "common name is outside the profile-checked identifiers",
				"common name is not one of the subject names the code-signing profile lists", 1))
		}
		return nil
	}
	if !leafSubjectNameAuthorized(CSRInfo{CommonName: info.CommonName}, listed) {
		return errors.New("crypto: common name is not one of the subject names the code-signing profile lists")
	}
	return nil
}

func leafSubjectPolicyEnabled(prof LeafProfile) bool {
	return prof.EnforceBoundSubject || leafSANPolicyConfigured(prof)
}

func leafSubjectNameAuthorized(info CSRInfo, extra []string) bool {
	for _, name := range append(append([]string(nil), info.DNSNames...), extra...) {
		if strings.EqualFold(strings.TrimSuffix(info.CommonName, "."), strings.TrimSuffix(name, ".")) {
			return true
		}
	}
	for _, names := range [][]string{info.IPAddresses, info.EmailAddresses, info.URIs} {
		if slices.Contains(names, info.CommonName) {
			return true
		}
	}
	return false
}

// subjectKeyID computes the RFC 5280 §4.2.1.2 method-1 key identifier: the SHA-1
// of the DER BIT STRING contents of the subject public key.
func subjectKeyID(pub any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal public key for SKI: %w", err)
	}
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("crypto: parse SPKI for SKI: %w", err)
	}
	sum := sha1.Sum(spki.SubjectPublicKey.Bytes) // #nosec G401 -- RFC 5280 4.2.1.2 method-1 SKID: an identifier, not integrity (CWE-328)
	return sum[:], nil
}

// leafKeyUsage maps the profile's key usages to the x509 bitmask, defaulting to
// digitalSignature+keyEncipherment (the prior served-leaf usage) when unset.
func leafKeyUsage(u *KeyUsages) x509.KeyUsage {
	if u == nil {
		return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}
	var ku x509.KeyUsage
	if u.DigitalSignature {
		ku |= x509.KeyUsageDigitalSignature
	}
	if u.KeyEncipherment {
		ku |= x509.KeyUsageKeyEncipherment
	}
	if u.KeyAgreement {
		ku |= x509.KeyUsageKeyAgreement
	}
	if u.DataEncipherment {
		ku |= x509.KeyUsageDataEncipherment
	}
	if ku == 0 { // never emit an empty key-usage extension
		ku = x509.KeyUsageDigitalSignature
	}
	return ku
}

func x509Extensions(exts []CertificateExtension) ([]pkix.Extension, error) {
	out := make([]pkix.Extension, 0, len(exts))
	for _, ext := range exts {
		oid, err := parseOID(ext.OID)
		if err != nil {
			return nil, fmt.Errorf("crypto: extension OID %q: %w", ext.OID, err)
		}
		out = append(out, pkix.Extension{
			Id:       oid,
			Critical: ext.Critical,
			Value:    append([]byte(nil), ext.Value...),
		})
	}
	return out, nil
}

func leafKeyUsageForProfile(prof LeafProfile) x509.KeyUsage {
	if prof.AllowedKeyUsages != nil {
		return leafKeyUsage(prof.AllowedKeyUsages)
	}
	if len(prof.AllowedExtKeyUsage) > 0 && !containsString(prof.AllowedExtKeyUsage, "serverAuth") {
		return x509.KeyUsageDigitalSignature
	}
	return leafKeyUsage(nil)
}

// policyOIDs parses dotted-OID strings into asn1.ObjectIdentifiers for the
// certificatePolicies extension (the deprecated x509 field).
func policyOIDs(dotted []string) ([]asn1.ObjectIdentifier, error) {
	var out []asn1.ObjectIdentifier
	for _, s := range dotted {
		oid, err := parseOID(s)
		if err != nil {
			return nil, fmt.Errorf("crypto: certificate policy OID %q: %w", s, err)
		}
		out = append(out, oid)
	}
	return out, nil
}

// modernPolicyOIDs parses dotted-OID strings into x509.OID for the Go 1.22+
// Certificate.Policies field.
func modernPolicyOIDs(dotted []string) ([]x509.OID, error) {
	var out []x509.OID
	for _, s := range dotted {
		oid, err := x509.ParseOID(s)
		if err != nil {
			return nil, fmt.Errorf("crypto: certificate policy OID %q: %w", s, err)
		}
		out = append(out, oid)
	}
	return out, nil
}

// dnsSuffixPermitted reports whether name is exactly or under one of the suffixes
// (exact-or-subdomain), the same predicate the CA name-constraint uses.
func dnsSuffixPermitted(name string, suffixes []string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for _, suf := range suffixes {
		suf = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(trimLeadingDot(suf))), ".")
		if suf == "" {
			continue
		}
		if name == suf || hasDotSuffix(name, suf) {
			return true
		}
	}
	return false
}

func leafSANPolicyConfigured(prof LeafProfile) bool {
	return len(prof.PermittedDNSSuffixes)+len(prof.PermittedIPCIDRs)+len(prof.PermittedEmailDomains)+len(prof.PermittedURIPrefixes) > 0
}

func parseLeafCIDRs(cidrs []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix: %w", raw, err)
		}
		out = append(out, network)
	}
	return out, nil
}

func ipInCIDRs(ip net.IP, cidrs []*net.IPNet) bool {
	for _, network := range cidrs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func emailDomainPermitted(email string, domains []string) bool {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	return dnsSuffixPermitted(email[at+1:], domains)
}

func uriPrefixPermitted(uri string, prefixes []string) bool {
	return URIPrefixPermitted(uri, prefixes)
}

// VerifyLeafSignedByCA reports whether leafDER was signed by the CA in caDER. It
// is the boundary helper callers use to confirm an issued certificate chains to
// its CA without importing crypto/x509 themselves (AN-3).
func VerifyLeafSignedByCA(leafDER, caDER []byte) error {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("crypto: parse leaf: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("crypto: parse CA: %w", err)
	}
	return VerifyCertificateIssuedBy(leaf, ca)
}

// VerifyCertificateSelfSignature reports whether der carries a valid signature
// by its own public key. Unlike VerifyLeafSignedByCA it does not require the
// certificate to be a CA, so it also accepts a self-signed end-entity
// certificate such as a protocol RA identity.
func VerifyCertificateSelfSignature(der []byte) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("crypto: parse certificate: %w", err)
	}
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return errors.New("crypto: certificate is not self-issued")
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
}

// VerifyCertKeyMatchPEM reports whether a PEM certificate and a PEM private key form
// a USABLE TLS identity — i.e. the key is the certificate's private key. It is the
// boundary helper a caller uses to prove a "cert + key" bundle is loadable as a TLS
// keypair (the dynamic PKI secret's GAP-004 guarantee) without importing crypto/tls
// itself (AN-3). It returns a non-nil error when the pair does not load or does not
// match.
func VerifyCertKeyMatchPEM(certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("crypto: certificate and key are not a usable TLS identity: %w", err)
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("crypto: serial: %w", err)
	}
	return serial, nil
}

// asErr is errors.As, kept local so the boundary's typed-error checks read
// crypto-internally without callers importing errors against crypto's types.
func asErr(err error, target any) bool { return errors.As(err, target) }

// parseOID parses a dotted object identifier ("2.23.140.1.2.1").
func parseOID(s string) (asn1.ObjectIdentifier, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a dotted OID")
	}
	oid := make(asn1.ObjectIdentifier, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid OID arc %q", p)
		}
		oid = append(oid, n)
	}
	return oid, nil
}

// LeafExtensionValue extracts the raw DER value of the non-core X.509 extension with
// the given dotted OID from a parsed certificate. It routes the crypto/x509 parse
// through the internal/crypto boundary (AN-3) so edition packages can read a custom
// extension they had this package emit (for example a PCAS succession-authority-epoch
// extension) without importing crypto/* themselves. found is false when the cert
// carries no such extension.
func LeafExtensionValue(certDER []byte, oid string) (value []byte, critical, found bool, err error) {
	target, err := parseOID(oid)
	if err != nil {
		return nil, false, false, fmt.Errorf("crypto: extension OID %q: %w", oid, err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, false, false, fmt.Errorf("crypto: parse certificate: %w", err)
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(target) {
			out := make([]byte, len(ext.Value))
			copy(out, ext.Value)
			return out, ext.Critical, true, nil
		}
	}
	return nil, false, false, nil
}

func trimLeadingDot(s string) string { return strings.TrimPrefix(s, ".") }

func hasDotSuffix(name, suffix string) bool { return strings.HasSuffix(name, "."+suffix) }

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// HostnameSyntaxOK reports whether name is a dot-separated sequence of LDH
// labels (letters, digits, hyphen, underscore; 1-63 bytes; no leading or
// trailing hyphen), allowing one leading "*" label, within 253 bytes. A
// suffix match alone is not a syntax check (C0461).
func HostnameSyntaxOK(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if i == 0 && label == "*" && len(labels) > 1 {
			continue
		}
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for j := 0; j < len(label); j++ {
			c := label[j]
			allowed := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !allowed {
				return false
			}
		}
	}
	return true
}

// checkIssuerNameConstraints refuses a CSR whose SANs fall outside the issuing
// CA certificate's own permitted/excluded subtrees (RFC 5280 4.2.1.10). It is the
// signer-side backstop for a profile whose lists were emptied or never set.
func checkIssuerNameConstraints(ca *x509.Certificate, csr *x509.CertificateRequest, serverAuth bool) error {
	for _, name := range csr.DNSNames {
		if err := nameInDomainConstraints(name, ca.PermittedDNSDomains, ca.ExcludedDNSDomains, false); err != nil {
			return &leafProfileError{fmt.Sprintf("DNS SAN %q violates the issuing CA's name constraints: %v", name, err)}
		}
	}
	for _, addr := range csr.EmailAddresses {
		if err := emailInConstraints(addr, ca.PermittedEmailAddresses, ca.ExcludedEmailAddresses); err != nil {
			return &leafProfileError{fmt.Sprintf("email SAN %q violates the issuing CA's name constraints: %v", addr, err)}
		}
	}
	for _, u := range csr.URIs {
		if err := nameInDomainConstraints(u.Hostname(), ca.PermittedURIDomains, ca.ExcludedURIDomains, true); err != nil {
			return &leafProfileError{fmt.Sprintf("URI SAN %q violates the issuing CA's name constraints: %v", u.String(), err)}
		}
	}
	// A subject CN that is a host name is held to the DNS constraints too, so a
	// relying party that falls back to it sees nothing the CA did not permit
	// (C0555). A dotted CN always counts. A single-label CN ("intranet") counts
	// when the leaf can be a TLS server certificate; on a client-only leaf it is
	// a person or workload name ("alice"). A CN with spaces or other non-label
	// characters is not a host name.
	if cn := csr.Subject.CommonName; cn != "" && !strings.Contains(cn, "*") && HostnameSyntaxOK(cn) &&
		(serverAuth || strings.Contains(strings.TrimSuffix(cn, "."), ".")) {
		if err := nameInDomainConstraints(cn, ca.PermittedDNSDomains, ca.ExcludedDNSDomains, false); err != nil {
			return &leafProfileError{fmt.Sprintf("subject CN %q violates the issuing CA's name constraints: %v", cn, err)}
		}
	}
	if err := checkDirectoryNameConstraints(ca, csr); err != nil {
		return err
	}
	for _, ip := range csr.IPAddresses {
		if len(ca.PermittedIPRanges) > 0 && !ipInCIDRs(ip, ca.PermittedIPRanges) {
			return &leafProfileError{fmt.Sprintf("IP SAN %q violates the issuing CA's name constraints: outside permitted ranges", ip)}
		}
		if ipInCIDRs(ip, ca.ExcludedIPRanges) {
			return &leafProfileError{fmt.Sprintf("IP SAN %q violates the issuing CA's name constraints: excluded range", ip)}
		}
	}
	return nil
}

// domainMatchesConstraint follows RFC 5280: "example.com" matches that host and
// its subdomains (a URI host constraint without a leading dot matches only that
// host); ".example.com" matches subdomains only.
func domainMatchesConstraint(name, constraint string, hostOnly bool) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	constraint = strings.TrimSuffix(strings.ToLower(constraint), ".")
	if constraint == "" {
		return true
	}
	if strings.HasPrefix(constraint, ".") {
		return strings.HasSuffix(name, constraint) && len(name) > len(constraint)
	}
	if name == constraint {
		return true
	}
	return !hostOnly && strings.HasSuffix(name, "."+constraint)
}

func nameInDomainConstraints(name string, permitted, excluded []string, hostOnly bool) error {
	for _, c := range excluded {
		if domainMatchesConstraint(name, c, hostOnly) {
			return fmt.Errorf("in excluded subtree %q", c)
		}
	}
	if len(permitted) == 0 {
		return nil
	}
	for _, c := range permitted {
		if domainMatchesConstraint(name, c, hostOnly) {
			return nil
		}
	}
	return fmt.Errorf("outside permitted subtrees")
}

func emailInConstraints(addr string, permitted, excluded []string) error {
	at := strings.LastIndex(addr, "@")
	if at <= 0 {
		return fmt.Errorf("malformed mailbox")
	}
	match := func(c string) bool {
		if strings.Contains(c, "@") {
			return strings.EqualFold(addr, c)
		}
		return domainMatchesConstraint(addr[at+1:], c, !strings.HasPrefix(c, "."))
	}
	for _, c := range excluded {
		if match(c) {
			return fmt.Errorf("in excluded subtree %q", c)
		}
	}
	if len(permitted) == 0 {
		return nil
	}
	for _, c := range permitted {
		if match(c) {
			return nil
		}
	}
	return fmt.Errorf("outside permitted subtrees")
}

var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// checkDirectoryNameConstraints applies the issuer's directoryName subtrees
// (which crypto/x509 does not expose) to the CSR subject: a subject is inside a
// subtree when the constraint's RDNs are a prefix of the subject's (RFC 5280
// 4.2.1.10). A malformed constraints extension refuses the request.
func checkDirectoryNameConstraints(ca *x509.Certificate, csr *x509.CertificateRequest) error {
	var ext []byte
	for _, e := range ca.Extensions {
		if e.Id.Equal(oidNameConstraints) {
			ext = e.Value
		}
	}
	if ext == nil {
		return nil
	}
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(ext, &seq); err != nil || len(rest) != 0 {
		return &leafProfileError{"issuing CA name constraints are malformed"}
	}
	var permitted, excluded [][]byte
	rest := seq.Bytes
	for len(rest) > 0 {
		var tree asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &tree); err != nil || tree.Class != asn1.ClassContextSpecific {
			return &leafProfileError{"issuing CA name constraints are malformed"}
		}
		bases, err := directoryNameBases(tree.Bytes)
		if err != nil {
			return err
		}
		if tree.Tag == 0 {
			permitted = append(permitted, bases...)
		} else {
			excluded = append(excluded, bases...)
		}
	}
	if len(permitted) == 0 && len(excluded) == 0 {
		return nil
	}
	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(csr.RawSubject, &subject); err != nil || len(rest) != 0 {
		return &leafProfileError{"CSR subject is malformed"}
	}
	for _, b := range excluded {
		if dnHasPrefix(subject, b) {
			return &leafProfileError{"subject DN violates the issuing CA's name constraints: in excluded subtree"}
		}
	}
	if len(permitted) == 0 {
		return nil
	}
	for _, b := range permitted {
		if dnHasPrefix(subject, b) {
			return nil
		}
	}
	return &leafProfileError{"subject DN violates the issuing CA's name constraints: outside permitted subtrees"}
}

// directoryNameBases returns the DER of each directoryName base ([4] Name) in a
// GeneralSubtrees body; other name types are handled by crypto/x509.
func directoryNameBases(body []byte) ([][]byte, error) {
	var out [][]byte
	for len(body) > 0 {
		var subtree asn1.RawValue
		var err error
		if body, err = asn1.Unmarshal(body, &subtree); err != nil {
			return nil, &leafProfileError{"issuing CA name constraints are malformed"}
		}
		var base asn1.RawValue
		if _, err := asn1.Unmarshal(subtree.Bytes, &base); err != nil {
			return nil, &leafProfileError{"issuing CA name constraints are malformed"}
		}
		if base.Class == asn1.ClassContextSpecific && base.Tag == 4 {
			out = append(out, base.Bytes)
		}
	}
	return out, nil
}

// dnHasPrefix reports whether the Name DER in base (an explicit [4] wrapper
// holding a SEQUENCE) is an RDN prefix of subject.
func dnHasPrefix(subject pkix.RDNSequence, base []byte) bool {
	var wrapped pkix.RDNSequence
	if _, err := asn1.Unmarshal(base, &wrapped); err != nil || len(wrapped) > len(subject) {
		return false
	}
	for i, rdn := range wrapped {
		if len(rdn) != len(subject[i]) {
			return false
		}
		for j, atv := range rdn {
			got := subject[i][j]
			if !atv.Type.Equal(got.Type) || !strings.EqualFold(fmt.Sprint(atv.Value), fmt.Sprint(got.Value)) {
				return false
			}
		}
	}
	return true
}
