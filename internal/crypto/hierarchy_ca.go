// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

const (
	defaultHierarchyRootTTL = 10 * 365 * 24 * time.Hour
	defaultHierarchyCATTL   = 5 * 365 * 24 * time.Hour
)

// HierarchyCAProfile is the crypto-boundary representation of a served private
// CA certificate. The signer passed to the functions below may be an isolated
// signing-service RemoteSigner, so the CA private key never enters the control
// plane.
type HierarchyCAProfile struct {
	CommonName string
	// Organization is the subject's O; empty leaves it out.
	Organization string
	// For a subordinate certificate these identify its parent's status
	// services. A self-signed trust anchor has no parent.
	CRLDistributionPoints []string
	OCSPServers           []string
	// SignatureAlgorithm names the reviewed CA public-key algorithm for imported
	// certificates. A signer-created CA still gets its key from the signer.
	SignatureAlgorithm  string
	PermittedDNSDomains []string
	// ExcludedDNSDomains carves holes out of the permitted set, IN the
	// certificate's name-constraints extension — an excluded subtree the
	// verifier enforces, not a note in our records (B6). Exclusion beats
	// permission in X.509 semantics, which is exactly why it exists here.
	ExcludedDNSDomains []string
	// A delegated CA may need to exclude an entire unused name form. An empty
	// subtree's behavior differs between X.509 verifiers, so the caller must
	// test the exact signed profile with its supported relying parties.
	PermittedIPRanges       []*net.IPNet
	ExcludedIPRanges        []*net.IPNet
	PermittedEmailAddresses []string
	ExcludedEmailAddresses  []string
	// PermittedURIDomains restricts the URIs the CA may certify to these
	// hosts, in the certificate's name constraints. URI name constraints
	// cover the host, not the URI scheme.
	PermittedURIDomains []string
	ExcludedURIDomains  []string
	MaxPathLen          int
	EKUs                []string
	TTL                 time.Duration
}

// IssuedHierarchyCA is the public result of CA certificate creation. It contains
// the certificate only; private key material remains inside the supplied signer.
type IssuedHierarchyCA struct {
	CommonName          string
	CertificateDER      []byte
	CertificatePEM      []byte
	Serial              string
	NotAfter            time.Time
	MaxPathLen          int
	PermittedDNSDomains []string
	EKUs                []string
}

// SelfSignedHierarchyCA creates a self-signed CA certificate using signer. The
// private key is signer-held; only the digest to sign crosses the signer boundary.
func SelfSignedHierarchyCA(signer DigestSigner, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	if profile.TTL <= 0 {
		profile.TTL = defaultHierarchyRootTTL
	}
	return signHierarchyCA(signer, signer.Public(), nil, profile)
}

// SignIntermediateHierarchyCA creates an intermediate CA certificate: childPublic
// is the public key of the signer-held child key, and parentSigner signs the
// certificate under parentCertDER.
func SignIntermediateHierarchyCA(parentCertDER []byte, parentSigner DigestSigner, childPublic PublicKey, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	parent, err := x509.ParseCertificate(parentCertDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse parent CA: %w", err)
	}
	parentHasPathLen := parent.MaxPathLen > 0 || parent.MaxPathLenZero
	if parentPathLengthExhausted(parent) {
		return IssuedHierarchyCA{}, ErrParentPathLengthExhausted
	}
	if len(profile.PermittedDNSDomains) == 0 {
		profile.PermittedDNSDomains = append([]string(nil), parent.PermittedDNSDomains...)
	}
	if len(profile.EKUs) == 0 {
		profile.EKUs = extKeyUsageStringsForCertificate(parent)
	}
	if parentHasPathLen {
		childPathLen := parent.MaxPathLen - 1
		if profile.MaxPathLen >= 0 && profile.MaxPathLen < childPathLen {
			childPathLen = profile.MaxPathLen
		}
		profile.MaxPathLen = childPathLen
	}
	if profile.TTL <= 0 {
		profile.TTL = defaultHierarchyCATTL
	}
	if notAfter := time.Now().Add(profile.TTL); notAfter.After(parent.NotAfter) {
		profile.TTL = time.Until(parent.NotAfter)
	}
	return signHierarchyCA(parentSigner, childPublic, parent, profile)
}

// SignIntermediateHierarchyCAFromCSR creates an intermediate CA certificate over a
// caller-held CA key. The CSR is verified inside the crypto boundary, the public key
// from the CSR becomes the subordinate CA public key, and parentSigner signs the
// resulting CA certificate. This is the SPIRE UpstreamAuthority path: SPIRE keeps its
// local CA private key, while trstctl signs the intermediate certificate through the
// isolated signer.
func SignIntermediateHierarchyCAFromCSR(parentCertDER []byte, parentSigner DigestSigner, csrDER []byte, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse intermediate CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: verify intermediate CSR signature: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: marshal intermediate CSR public key: %w", err)
	}
	if profile.CommonName == "" {
		profile.CommonName = csr.Subject.CommonName
	}
	return SignIntermediateHierarchyCA(parentCertDER, parentSigner, PublicKey{DER: pubDER}, profile)
}

// VerifyImportedOfflineRoot validates a public root certificate produced outside
// trstctl's hot path. It never accepts private-key bytes; callers pass only the
// certificate DER. The root must be a self-signed CA with certificate-signing
// capability and must match the operator-reviewed profile bound to the ceremony.
func VerifyImportedOfflineRoot(certDER []byte, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse offline root: %w", err)
	}
	if err := verifyCAUsable(cert, "offline root"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := refuseCeremonyCertificate(cert, "the offline root"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := VerifyCertificateIssuedBy(cert, cert); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: offline root is not self-signed: %w", err)
	}
	if err := verifyImportedProfile(cert, profile); err != nil {
		return IssuedHierarchyCA{}, err
	}
	return hierarchyResultFromCert(cert), nil
}

// VerifyOfflineSignedIntermediate validates an intermediate CA certificate signed
// by an offline parent root. The certificate must chain to parentCertDER, obey the
// parent's path-length boundary, match the reviewed profile, and contain exactly
// the public key held by the served signer handle.
func VerifyOfflineSignedIntermediate(parentCertDER, certDER []byte, signerPublic PublicKey, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	parent, err := x509.ParseCertificate(parentCertDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse offline parent root: %w", err)
	}
	if err := verifyCAUsable(parent, "offline parent root"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := refuseCeremonyCertificate(parent, "the offline parent root"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse offline-signed intermediate: %w", err)
	}
	if err := verifyCAUsable(cert, "offline-signed intermediate"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := refuseCeremonyCertificate(cert, "the offline-signed intermediate"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := VerifyCertificateIssuedBy(cert, parent); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: intermediate is not signed by offline root: %w", err)
	}
	if err := verifyChildPathLen(parent, cert); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if cert.NotAfter.After(parent.NotAfter) {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: intermediate outlives offline root")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: marshal intermediate public key: %w", err)
	}
	if !bytes.Equal(pubDER, signerPublic.DER) {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: intermediate public key does not match signer-held key")
	}
	if err := verifyImportedProfile(cert, profile); err != nil {
		return IssuedHierarchyCA{}, err
	}
	return hierarchyResultFromCert(cert), nil
}

// VerifyImportedCAChain validates an existing CA certificate chain whose private
// key is already custodied by the signer. chainDER[0] is the imported issuing CA
// certificate; any following certificates must build to a self-signed root. The
// first certificate's public key must match signerPublic, proving the signer-held
// handle can actually operate this imported CA without moving private bytes into
// the control plane.
func VerifyImportedCAChain(chainDER [][]byte, signerPublic PublicKey, profile HierarchyCAProfile) (IssuedHierarchyCA, string, error) {
	if len(chainDER) == 0 {
		return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported CA chain is empty")
	}
	certs := make([]*x509.Certificate, 0, len(chainDER))
	for i, der := range chainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: parse imported CA chain certificate %d: %w", i, err)
		}
		if err := verifyCAUsable(cert, "imported CA chain certificate"); err != nil {
			return IssuedHierarchyCA{}, "", err
		}
		label := "the imported CA"
		if i > 0 {
			label = fmt.Sprintf("imported CA chain certificate %d", i)
		}
		if err := refuseCeremonyCertificate(cert, label); err != nil {
			return IssuedHierarchyCA{}, "", err
		}
		certs = append(certs, cert)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	if err != nil {
		return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: marshal imported CA public key: %w", err)
	}
	if !bytes.Equal(pubDER, signerPublic.DER) {
		return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported CA public key does not match signer-held key")
	}
	if err := verifyImportedProfile(certs[0], profile); err != nil {
		return IssuedHierarchyCA{}, "", err
	}
	if len(certs) == 1 {
		if err := VerifyCertificateIssuedBy(certs[0], certs[0]); err != nil {
			return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported root is not self-signed: %w", err)
		}
		return hierarchyResultFromCert(certs[0]), "root", nil
	}
	for i := 0; i < len(certs)-1; i++ {
		child, parent := certs[i], certs[i+1]
		if err := VerifyCertificateIssuedBy(child, parent); err != nil {
			return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported CA chain certificate %d is not signed by certificate %d: %w", i, i+1, err)
		}
		if err := verifyChildPathLen(parent, child); err != nil {
			return IssuedHierarchyCA{}, "", err
		}
		if child.NotAfter.After(parent.NotAfter) {
			return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported CA chain certificate %d outlives issuer", i)
		}
	}
	root := certs[len(certs)-1]
	if err := VerifyCertificateIssuedBy(root, root); err != nil {
		return IssuedHierarchyCA{}, "", fmt.Errorf("crypto: imported CA chain root is not self-signed: %w", err)
	}
	return hierarchyResultFromCert(certs[0]), "intermediate", nil
}

// VerifyExistingCAIssuerChain checks the public issuer chain an operator pins
// before trstctl creates a new signer-held child key. It does not claim that
// trstctl holds the issuer key; the later import must verify the externally
// signed child against this exact chain and the new signer-held public key.
func VerifyExistingCAIssuerChain(chainDER [][]byte) (IssuedHierarchyCA, error) {
	if len(chainDER) == 0 {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: existing CA issuer chain is empty")
	}
	certs := make([]*x509.Certificate, 0, len(chainDER))
	for i, der := range chainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse existing CA issuer certificate %d: %w", i, err)
		}
		if err := verifyCAUsable(cert, "existing CA issuer certificate"); err != nil {
			return IssuedHierarchyCA{}, err
		}
		certs = append(certs, cert)
	}
	if certs[0].MaxPathLenZero {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: existing CA issuer cannot sign another intermediate")
	}
	for i := 0; i < len(certs)-1; i++ {
		if err := VerifyCertificateIssuedBy(certs[i], certs[i+1]); err != nil {
			return IssuedHierarchyCA{}, fmt.Errorf("crypto: existing CA issuer chain certificate %d is not signed by certificate %d: %w", i, i+1, err)
		}
		if err := verifyChildPathLen(certs[i+1], certs[i]); err != nil {
			return IssuedHierarchyCA{}, err
		}
		if certs[i].NotAfter.After(certs[i+1].NotAfter) {
			return IssuedHierarchyCA{}, fmt.Errorf("crypto: existing CA issuer certificate %d outlives its issuer", i)
		}
	}
	root := certs[len(certs)-1]
	if err := VerifyCertificateIssuedBy(root, root); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: existing CA issuer root is not self-signed: %w", err)
	}
	return hierarchyResultFromCert(certs[0]), nil
}

// VerifyCertificateSigner proves that certDER names the exact public key held by
// signerPublic. It is used at production assembly boundaries before a configured
// CA certificate is paired with an isolated signer handle; accepting two
// unrelated values would make startup look healthy and every later signature
// fail (or, worse, attest the wrong custody key).
func VerifyCertificateSigner(certDER []byte, signerPublic PublicKey) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("crypto: parse signer-backed CA certificate: %w", err)
	}
	if err := verifyCAUsable(cert, "signer-backed CA"); err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("crypto: marshal signer-backed CA public key: %w", err)
	}
	if !bytes.Equal(publicDER, signerPublic.DER) {
		return fmt.Errorf("crypto: configured CA public key does not match signer-held key")
	}
	return nil
}

// HierarchyCAProfileFromCertificate extracts the public policy lane from a CA
// certificate. Callers may override only the lifetime: rotation preserves name,
// path-length, DNS, and EKU constraints instead of accepting a caller-authored
// broader profile.
func HierarchyCAProfileFromCertificate(certDER []byte, ttl time.Duration) (HierarchyCAProfile, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return HierarchyCAProfile{}, fmt.Errorf("crypto: parse CA rotation predecessor: %w", err)
	}
	if err := verifyCAUsable(cert, "CA rotation predecessor"); err != nil {
		return HierarchyCAProfile{}, err
	}
	result := hierarchyResultFromCert(cert)
	// C0476: carry the predecessor's COMPLETE name-constraint set and every EKU
	// (including custom OIDs), so a rotated successor never widens its lane.
	return HierarchyCAProfile{
		CommonName: result.CommonName, PermittedDNSDomains: result.PermittedDNSDomains,
		ExcludedDNSDomains:      append([]string(nil), cert.ExcludedDNSDomains...),
		PermittedIPRanges:       append([]*net.IPNet(nil), cert.PermittedIPRanges...),
		ExcludedIPRanges:        append([]*net.IPNet(nil), cert.ExcludedIPRanges...),
		PermittedEmailAddresses: append([]string(nil), cert.PermittedEmailAddresses...),
		ExcludedEmailAddresses:  append([]string(nil), cert.ExcludedEmailAddresses...),
		PermittedURIDomains:     append([]string(nil), cert.PermittedURIDomains...),
		ExcludedURIDomains:      append([]string(nil), cert.ExcludedURIDomains...),
		MaxPathLen:              result.MaxPathLen, EKUs: extKeyUsageStringsForCertificate(cert), TTL: ttl,
	}, nil
}

// CrossSignHierarchyCA re-issues targetCertDER's subject and public key under the
// isolated issuerSigner. The target's constraints are carried forward and
// clamped to the issuer's lane, so a cross-certificate cannot widen DNS scope or
// subordinate-CA depth.
func CrossSignHierarchyCA(issuerCertDER []byte, issuerSigner DigestSigner, targetCertDER []byte) (IssuedHierarchyCA, error) {
	issuer, err := x509.ParseCertificate(issuerCertDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse cross-sign issuer: %w", err)
	}
	if err := verifyCAUsable(issuer, "cross-sign issuer"); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := VerifyCertificateSigner(issuerCertDER, issuerSigner.Public()); err != nil {
		return IssuedHierarchyCA{}, err
	}
	tmpl, target, err := crossSignTemplate(issuer, targetCertDER)
	if err != nil {
		return IssuedHierarchyCA{}, err
	}
	adapter, err := newX509Signer(issuerSigner)
	if err != nil {
		return IssuedHierarchyCA{}, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, target.PublicKey, adapter)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: cross-sign CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse issued cross-certificate: %w", err)
	}
	if err := VerifyCrossSignedCA(issuerCertDER, targetCertDER, der); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: verify issued cross-certificate: %w", err)
	}
	return hierarchyResultFromCert(cert), nil
}

// VerifyCrossSignedCA verifies public-only cross-sign material imported from an
// offline root. No private key enters the caller: the cross-certificate must be
// signed by issuerCertDER and must retain targetCertDER's subject and public key.
func VerifyCrossSignedCA(issuerCertDER, targetCertDER, crossCertDER []byte) error {
	issuer, err := x509.ParseCertificate(issuerCertDER)
	if err != nil {
		return fmt.Errorf("crypto: parse cross-sign issuer: %w", err)
	}
	target, err := x509.ParseCertificate(targetCertDER)
	if err != nil {
		return fmt.Errorf("crypto: parse cross-sign target: %w", err)
	}
	cross, err := x509.ParseCertificate(crossCertDER)
	if err != nil {
		return fmt.Errorf("crypto: parse imported cross-certificate: %w", err)
	}
	if err := verifyCAUsable(issuer, "cross-sign issuer"); err != nil {
		return err
	}
	if err := refuseCeremonyCertificate(target, "the cross-sign target"); err != nil {
		return err
	}
	if err := verifyCAUsable(target, "cross-sign target"); err != nil {
		return err
	}
	if err := verifyCAUsable(cross, "imported cross-certificate"); err != nil {
		return err
	}
	if err := VerifyCertificateIssuedBy(cross, issuer); err != nil {
		return fmt.Errorf("crypto: imported cross-certificate is not signed by the declared issuer: %w", err)
	}
	if !bytes.Equal(cross.RawSubject, target.RawSubject) || !bytes.Equal(cross.RawSubjectPublicKeyInfo, target.RawSubjectPublicKeyInfo) {
		return fmt.Errorf("crypto: imported cross-certificate does not retain target subject and public key")
	}
	if cross.NotAfter.After(issuer.NotAfter) || cross.NotAfter.After(target.NotAfter) ||
		cross.NotBefore.Before(issuer.NotBefore) || cross.NotBefore.Before(target.NotBefore) {
		return fmt.Errorf("crypto: imported cross-certificate widens a validity window")
	}
	if cross.KeyUsage != target.KeyUsage || cross.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("crypto: imported cross-certificate alters CA key usages")
	}
	issuerPath, issuerHasPath := hierarchyCrossPathLen(issuer)
	targetPath, targetHasPath := hierarchyCrossPathLen(target)
	crossPath, crossHasPath := hierarchyCrossPathLen(cross)
	if issuerHasPath && issuerPath == 0 {
		return fmt.Errorf("crypto: imported cross-sign issuer path-length constraint is exhausted")
	}
	if issuerHasPath && (!crossHasPath || crossPath > issuerPath) {
		return fmt.Errorf("crypto: imported cross-certificate widens issuer path-length")
	}
	if targetHasPath && (!crossHasPath || crossPath > targetPath) {
		return fmt.Errorf("crypto: imported cross-certificate widens target path-length")
	}
	expectedDNS := hierarchyIntersectDNS(target.PermittedDNSDomains, issuer.PermittedDNSDomains)
	if !sameStringSet(cross.PermittedDNSDomains, expectedDNS) ||
		!hierarchyDNSWithin(cross.PermittedDNSDomains, issuer.PermittedDNSDomains) ||
		!hierarchyDNSWithin(cross.PermittedDNSDomains, target.PermittedDNSDomains) {
		return fmt.Errorf("crypto: imported cross-certificate widens DNS constraints")
	}
	expectedEKUs, expectedCustom, err := hierarchyIntersectCertEKUs(target, issuer)
	if err != nil || !sameExtKeyUsageSet(cross.ExtKeyUsage, expectedEKUs) ||
		!sameOIDSet(cross.UnknownExtKeyUsage, expectedCustom) {
		return fmt.Errorf("crypto: imported cross-certificate widens or alters extended key usages")
	}
	if !hierarchyCrossNameConstraintsHeld(target, cross) {
		return fmt.Errorf("crypto: imported cross-certificate drops or widens the target's name constraints")
	}
	if len(target.SubjectKeyId) == 0 || !bytes.Equal(cross.SubjectKeyId, target.SubjectKeyId) {
		return fmt.Errorf("crypto: imported cross-certificate has the wrong subject key identifier")
	}
	if len(issuer.SubjectKeyId) == 0 || !bytes.Equal(cross.AuthorityKeyId, issuer.SubjectKeyId) {
		return fmt.Errorf("crypto: imported cross-certificate has the wrong authority key identifier")
	}
	return nil
}

func hierarchyCrossPathLen(cert *x509.Certificate) (int, bool) {
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		return cert.MaxPathLen, true
	}
	return 0, false
}

func hierarchyIntersectDNS(target, issuer []string) []string {
	if len(issuer) == 0 {
		return append([]string(nil), target...)
	}
	if len(target) == 0 {
		return append([]string(nil), issuer...)
	}
	var out []string
	for _, candidate := range target {
		for _, allowed := range issuer {
			if dnsConstraintWithin(candidate, allowed) {
				out = append(out, candidate)
				break
			}
			if dnsConstraintWithin(allowed, candidate) {
				out = append(out, allowed)
				break
			}
		}
	}
	sort.Strings(out)
	return compactSortedStrings(out)
}

// hierarchyIntersectCertEKUs intersects the EKUs of target and issuer over
// known usages AND custom OIDs (C0477). A side is unrestricted only when it has
// no EKUs at all or asserts anyExtendedKeyUsage; a custom-OID-only target is
// restricted, so it never inherits the issuer's usages or goes unrestricted.
func hierarchyIntersectCertEKUs(target, issuer *x509.Certificate) ([]x509.ExtKeyUsage, []asn1.ObjectIdentifier, error) {
	unrestricted := func(c *x509.Certificate) bool {
		return len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny)
	}
	copyOf := func(c *x509.Certificate) ([]x509.ExtKeyUsage, []asn1.ObjectIdentifier) {
		return append([]x509.ExtKeyUsage(nil), c.ExtKeyUsage...), append([]asn1.ObjectIdentifier(nil), c.UnknownExtKeyUsage...)
	}
	switch tu, iu := unrestricted(target), unrestricted(issuer); {
	case tu && iu:
		return nil, nil, nil
	case tu:
		k, c := copyOf(issuer)
		return k, c, nil
	case iu:
		k, c := copyOf(target)
		return k, c, nil
	}
	var known []x509.ExtKeyUsage
	for _, usage := range target.ExtKeyUsage {
		if slices.Contains(issuer.ExtKeyUsage, usage) {
			known = append(known, usage)
		}
	}
	var custom []asn1.ObjectIdentifier
	for _, oid := range target.UnknownExtKeyUsage {
		if slices.ContainsFunc(issuer.UnknownExtKeyUsage, oid.Equal) {
			custom = append(custom, oid)
		}
	}
	if len(known)+len(custom) == 0 {
		return nil, nil, fmt.Errorf("crypto: cross-sign issuer and target EKU constraints do not overlap")
	}
	return known, custom, nil
}

func sameOIDSet(a, b []asn1.ObjectIdentifier) bool {
	if len(a) != len(b) {
		return false
	}
	as, bs := make([]string, len(a)), make([]string, len(b))
	for i := range a {
		as[i], bs[i] = a[i].String(), b[i].String()
	}
	return sameStringSet(as, bs)
}

func ipNetStrings(nets []*net.IPNet) []string {
	out := make([]string, 0, len(nets))
	for _, n := range nets {
		out = append(out, n.String())
	}
	return out
}

func stringSubset(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

// hierarchyCrossNameConstraintsHeld reports whether cross keeps every
// non-DNS-permitted name constraint of target: each excluded subtree is still
// excluded, and permitted IP/email/URI sets are present and no wider.
func hierarchyCrossNameConstraintsHeld(target, cross *x509.Certificate) bool {
	if !stringSubset(target.ExcludedDNSDomains, cross.ExcludedDNSDomains) ||
		!stringSubset(ipNetStrings(target.ExcludedIPRanges), ipNetStrings(cross.ExcludedIPRanges)) ||
		!stringSubset(target.ExcludedEmailAddresses, cross.ExcludedEmailAddresses) ||
		!stringSubset(target.ExcludedURIDomains, cross.ExcludedURIDomains) {
		return false
	}
	within := func(t, c []string) bool { return len(t) == 0 || (len(c) > 0 && stringSubset(c, t)) }
	return within(ipNetStrings(target.PermittedIPRanges), ipNetStrings(cross.PermittedIPRanges)) &&
		within(target.PermittedEmailAddresses, cross.PermittedEmailAddresses) &&
		within(target.PermittedURIDomains, cross.PermittedURIDomains)
}

func sameExtKeyUsageSet(a, b []x509.ExtKeyUsage) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[x509.ExtKeyUsage]int, len(a))
	for _, usage := range a {
		counts[usage]++
	}
	for _, usage := range b {
		if counts[usage] == 0 {
			return false
		}
		counts[usage]--
	}
	return true
}

func hierarchyDNSWithin(values, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		matched := false
		for _, parent := range allowed {
			if dnsConstraintWithin(value, parent) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func dnsConstraintWithin(value, parent string) bool {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), ".")
	parent = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(parent)), ".")
	return value == parent || strings.HasSuffix(value, "."+parent)
}

func compactSortedStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func signHierarchyCA(signer DigestSigner, subjectPublic PublicKey, issuer *x509.Certificate, profile HierarchyCAProfile) (IssuedHierarchyCA, error) {
	// Never certify a weak key as a CA, whoever asks (eMudhra, Part 4): the
	// served signer's own keys, a SPIRE CSR's, an edge device's.
	if err := RefuseWeakKey(subjectPublic); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if strings.TrimSpace(profile.CommonName) == "" {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: CA common name is required")
	}
	if profile.TTL <= 0 {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: CA TTL must be positive")
	}
	// A post-quantum issuer or subject (RFC 9881 ML-DSA) takes the opaque
	// route: x509 encodes the body with throwaway classical material, then the
	// real subject key and the issuer's ML-DSA signature replace it.
	_, pureIssuer := pureX509Signer(signer)
	_, pureSubject := PureX509Algorithm(subjectPublic.Algorithm)
	var adapter *x509Signer
	var err error
	if pureIssuer {
		metaKey, metaAdapter, metaErr := metadataSigner(signer)
		if metaErr != nil {
			return IssuedHierarchyCA{}, metaErr
		}
		defer metaKey.Destroy()
		adapter = metaAdapter
	} else if adapter, err = newX509Signer(signer); err != nil {
		return IssuedHierarchyCA{}, err
	}
	var pub any
	var ski, subjectSPKI []byte
	if pureSubject {
		if subjectSPKI, err = PureSubjectPublicKeyInfo(subjectPublic); err != nil {
			return IssuedHierarchyCA{}, err
		}
		ski = pureSubjectKeyID(subjectPublic)
		placeholder, keyErr := GenerateLockedKey(ECDSAP256)
		if keyErr != nil {
			return IssuedHierarchyCA{}, keyErr
		}
		defer placeholder.Destroy()
		if pub, err = parsePKIXPublicKey(placeholder.Public()); err != nil {
			return IssuedHierarchyCA{}, err
		}
	} else {
		if pub, err = parsePKIXPublicKey(subjectPublic); err != nil {
			return IssuedHierarchyCA{}, err
		}
		if ski, err = subjectKeyID(pub); err != nil {
			return IssuedHierarchyCA{}, err
		}
	}
	serial, err := randomSerial()
	if err != nil {
		return IssuedHierarchyCA{}, err
	}
	knownEKUs, customEKUs, err := caExtKeyUsage(profile.EKUs)
	if err != nil {
		return IssuedHierarchyCA{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:            serial,
		Subject:                 hierarchySubject(profile),
		NotBefore:               IssuanceNotBefore(now),
		NotAfter:                now.Add(profile.TTL),
		KeyUsage:                x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:   true,
		IsCA:                    true,
		SubjectKeyId:            ski,
		PermittedDNSDomains:     profile.PermittedDNSDomains,
		ExcludedDNSDomains:      profile.ExcludedDNSDomains,
		PermittedIPRanges:       profile.PermittedIPRanges,
		ExcludedIPRanges:        profile.ExcludedIPRanges,
		PermittedEmailAddresses: profile.PermittedEmailAddresses,
		ExcludedEmailAddresses:  profile.ExcludedEmailAddresses,
		PermittedURIDomains:     profile.PermittedURIDomains,
		ExcludedURIDomains:      profile.ExcludedURIDomains,
		PermittedDNSDomainsCritical: len(profile.PermittedDNSDomains) > 0 || len(profile.ExcludedDNSDomains) > 0 ||
			len(profile.PermittedIPRanges) > 0 || len(profile.ExcludedIPRanges) > 0 ||
			len(profile.PermittedEmailAddresses) > 0 || len(profile.ExcludedEmailAddresses) > 0 ||
			len(profile.PermittedURIDomains) > 0 || len(profile.ExcludedURIDomains) > 0,
		ExtKeyUsage:        knownEKUs,
		UnknownExtKeyUsage: customEKUs,
	}
	if profile.MaxPathLen >= 0 {
		tmpl.MaxPathLen = profile.MaxPathLen
		tmpl.MaxPathLenZero = profile.MaxPathLen == 0
	}
	selfSigned := issuer == nil
	verifyIssuer := issuer
	if selfSigned {
		issuer = tmpl
		tmpl.AuthorityKeyId = ski
	} else {
		tmpl.CRLDistributionPoints = append([]string(nil), profile.CRLDistributionPoints...)
		tmpl.OCSPServer = append([]string(nil), profile.OCSPServers...)
		if len(issuer.SubjectKeyId) > 0 {
			tmpl.AuthorityKeyId = issuer.SubjectKeyId
		}
		if pureIssuer {
			// x509 wants the encoding key to match the parent's: hand it the
			// throwaway public key; the real issuer still verifies below.
			encodingIssuer := *issuer
			encodingIssuer.PublicKey = adapter.Public()
			issuer = &encodingIssuer
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, adapter)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: sign CA certificate: %w", err)
	}
	if pureIssuer || pureSubject {
		if der, err = completeOpaqueCertificate(signer, der, subjectSPKI); err != nil {
			return IssuedHierarchyCA{}, fmt.Errorf("crypto: sign CA certificate: %w", err)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return IssuedHierarchyCA{}, err
	}
	if selfSigned {
		verifyIssuer = cert
	}
	if err := VerifyCertificateIssuedBy(cert, verifyIssuer); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: issued CA failed verification: %w", err)
	}
	return IssuedHierarchyCA{
		CommonName:          cert.Subject.CommonName,
		CertificateDER:      der,
		CertificatePEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Serial:              cert.SerialNumber.Text(16),
		NotAfter:            cert.NotAfter,
		MaxPathLen:          profile.MaxPathLen,
		PermittedDNSDomains: append([]string(nil), profile.PermittedDNSDomains...),
		EKUs:                append([]string(nil), profile.EKUs...),
	}, nil
}

func verifyCAUsable(cert *x509.Certificate, label string) error {
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return fmt.Errorf("crypto: %s is not a valid CA certificate", label)
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("crypto: %s is not currently valid", label)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("crypto: %s is missing keyCertSign usage", label)
	}
	if cert.SerialNumber == nil {
		return fmt.Errorf("crypto: %s has no serial number", label)
	}
	return nil
}

func verifyChildPathLen(parent, child *x509.Certificate) error {
	parentHasPathLen := parent.MaxPathLen > 0 || parent.MaxPathLenZero
	if !parentHasPathLen {
		return nil
	}
	if parent.MaxPathLen == 0 {
		return fmt.Errorf("crypto: offline root path-length constraint is exhausted")
	}
	childHasPathLen := child.MaxPathLen > 0 || child.MaxPathLenZero
	if !childHasPathLen {
		return fmt.Errorf("crypto: offline-signed intermediate is missing path-length constraint")
	}
	if child.MaxPathLen > parent.MaxPathLen-1 {
		return fmt.Errorf("crypto: offline-signed intermediate path-length exceeds offline root")
	}
	return nil
}

// ImportedCASignatureAlgorithms lists the reviewed public-key algorithms an
// imported CA certificate may carry, as the platform labels them (A25).
var ImportedCASignatureAlgorithms = []string{"ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}

// ImportedCASignatureAlgorithmSupported reports whether a reviewed label is one
// the import path verifies; the comparison is case-insensitive.
func ImportedCASignatureAlgorithmSupported(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	for _, allowed := range ImportedCASignatureAlgorithms {
		if label == allowed {
			return true
		}
	}
	return false
}

func verifyImportedProfile(cert *x509.Certificate, profile HierarchyCAProfile) error {
	if strings.TrimSpace(cert.Subject.CommonName) == "" ||
		(profile.CommonName != "" && strings.TrimSpace(profile.CommonName) == "") {
		return fmt.Errorf("crypto: imported CA common name is required")
	}
	if profile.CommonName != "" && cert.Subject.CommonName != profile.CommonName {
		return fmt.Errorf("crypto: imported CA common name %q does not match ceremony profile %q", cert.Subject.CommonName, profile.CommonName)
	}
	if profile.SignatureAlgorithm != "" {
		// A25: an imported (offline-held) CA may use any key algorithm the
		// platform can verify and label; the reviewed label must name the key
		// the certificate actually carries. A signer-created CA is still bound
		// to what the served signer path mints (checked before this).
		reviewed := strings.ToLower(strings.TrimSpace(profile.SignatureAlgorithm))
		if !ImportedCASignatureAlgorithmSupported(reviewed) {
			return fmt.Errorf("crypto: unsupported reviewed CA signature_algorithm %q", profile.SignatureAlgorithm)
		}
		if actual := publicKeyAlgorithmLabel(cert); actual != reviewed {
			return fmt.Errorf("crypto: imported CA public key (%s) does not match reviewed %s signature_algorithm", actual, strings.ToUpper(reviewed))
		}
	}
	if profile.TTL > 0 && cert.NotAfter.After(time.Now().Add(profile.TTL)) {
		return fmt.Errorf("crypto: imported CA expires after reviewed ttl_seconds horizon")
	}
	if profile.MaxPathLen >= 0 {
		hasPathLen := cert.MaxPathLen > 0 || cert.MaxPathLenZero
		if !hasPathLen {
			return fmt.Errorf("crypto: imported CA is missing path-length constraint")
		}
		if cert.MaxPathLen != profile.MaxPathLen {
			return fmt.Errorf("crypto: imported CA max_path_len %d does not match ceremony profile %d", cert.MaxPathLen, profile.MaxPathLen)
		}
	}
	if len(profile.PermittedDNSDomains) > 0 && !sameStringSet(profile.PermittedDNSDomains, cert.PermittedDNSDomains) {
		return fmt.Errorf("crypto: imported CA permitted DNS domains do not match ceremony profile: the certificate permits [%s] and the ceremony asked for [%s]. "+
			"Set the ceremony's permitted_dns_domains to what the certificate has, or import a certificate made with the constraint the ceremony asks for",
			strings.Join(cert.PermittedDNSDomains, ", "), strings.Join(profile.PermittedDNSDomains, ", "))
	}
	if len(profile.EKUs) > 0 && !sameStringSet(profile.EKUs, extKeyUsageStringsForCertificate(cert)) {
		return fmt.Errorf("crypto: imported CA extended key usages do not match ceremony profile")
	}
	return nil
}

func hierarchyResultFromCert(cert *x509.Certificate) IssuedHierarchyCA {
	maxPathLen := cert.MaxPathLen
	if cert.MaxPathLen == 0 && !cert.MaxPathLenZero {
		maxPathLen = -1
	}
	return IssuedHierarchyCA{
		CommonName:          cert.Subject.CommonName,
		CertificateDER:      append([]byte(nil), cert.Raw...),
		CertificatePEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		Serial:              cert.SerialNumber.Text(16),
		NotAfter:            cert.NotAfter,
		MaxPathLen:          maxPathLen,
		PermittedDNSDomains: append([]string(nil), cert.PermittedDNSDomains...),
		EKUs:                extKeyUsageStrings(cert.ExtKeyUsage),
	}
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

func parsePKIXPublicKey(pub PublicKey) (any, error) {
	if len(pub.DER) == 0 {
		return nil, fmt.Errorf("crypto: public key is empty")
	}
	parsed, err := x509.ParsePKIXPublicKey(pub.DER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse public key: %w", err)
	}
	return parsed, nil
}

// extKeyUsageStrings renders a certificate's extended key usages for comparison
// against a ceremony profile.
//
// It is deliberately TOTAL: every input produces an output token. The previous
// version listed five usages and silently dropped everything else, which turned
// a set comparison into a false match — a CA carrying [serverAuth, ocspSigning]
// rendered as ["serverAuth"] and so "matched" a reviewed profile of
// ["serverAuth"], accepting a more capable authority than the ceremony
// approved. Anything unrecognized now renders as a distinguishable token that
// cannot equal a profile name, so an unknown usage fails the comparison instead
// of disappearing from it.
//
// Callers that compare against a certificate must also account for
// UnknownExtKeyUsage (custom OIDs); see extKeyUsageStringsForCertificate.
func extKeyUsageStrings(usages []x509.ExtKeyUsage) []string {
	out := make([]string, 0, len(usages))
	for _, u := range usages {
		out = append(out, extKeyUsageString(u))
	}
	return out
}

// extKeyUsageString renders one EKU in exactly the vocabulary caExtKeyUsage
// parses (AUD-201 follow-up E1/V13): the consumer's own name table for the
// conventional usages, and the DOTTED OID — the parseable form, mirroring
// certinfo — for every other usage Go knows. The totality fix that stopped
// usages silently vanishing from ceremony comparisons had rendered
// ipsecEndSystem/ipsecTunnel/ipsecUser and unrecognized-eku-N, tokens the
// signing path could not parse back — so inheriting an EKU from an imported
// enterprise root hard-failed child issuance instead of merely comparing.
func extKeyUsageString(u x509.ExtKeyUsage) string {
	for _, def := range extKeyUsageDefs {
		if def.usage == u {
			return def.name
		}
	}
	if oid := certinfo.ExtKeyUsageOID(u); oid != nil {
		return oid.String()
	}
	// Never silently drop: an unrecognized usage must break the match. The
	// round-trip totality test proves this branch is unreachable for every
	// usage the current Go release defines.
	return fmt.Sprintf("unrecognized-eku-%d", int(u))
}

// extKeyUsageStringsForCertificate is extKeyUsageStrings over everything a
// certificate actually asserts, including custom-OID usages Go parks in
// UnknownExtKeyUsage. Comparing a profile against only cert.ExtKeyUsage would
// ignore, say, 1.3.6.1.4.1.311.20.2.2 entirely.
func extKeyUsageStringsForCertificate(cert *x509.Certificate) []string {
	out := extKeyUsageStrings(cert.ExtKeyUsage)
	for _, oid := range cert.UnknownExtKeyUsage {
		out = append(out, oid.String())
	}
	return out
}

func caExtKeyUsage(names []string) ([]x509.ExtKeyUsage, []asn1.ObjectIdentifier, error) {
	if len(names) == 0 {
		return nil, nil, nil
	}
	var known []x509.ExtKeyUsage
	var custom []asn1.ObjectIdentifier
	for _, name := range names {
		if usage, ok := knownExtKeyUsage(name); ok {
			known = append(known, usage)
			continue
		}
		oid, err := parseDottedOID(name)
		if err != nil {
			return nil, nil, fmt.Errorf("unsupported CA extended key usage %q", name)
		}
		custom = append(custom, oid)
	}
	return known, custom, nil
}

// SignerBackedCAKeyAlgorithm maps a reviewed CA signature_algorithm label to
// the key the served signer mints for it: ecdsa-p256 (the default) or an
// ML-DSA parameter set for a post-quantum hierarchy (RFC 9881, A26/A27).
func SignerBackedCAKeyAlgorithm(label string) (Algorithm, error) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "", "ecdsa-p256":
		return ECDSAP256, nil
	case "ml-dsa-44":
		return Algorithm("ML-DSA-44"), nil
	case "ml-dsa-65":
		return Algorithm("ML-DSA-65"), nil
	case "ml-dsa-87":
		return Algorithm("ML-DSA-87"), nil
	default:
		return "", fmt.Errorf("crypto: signature_algorithm %q is not one the served signer path mints (ecdsa-p256, ml-dsa-44, ml-dsa-65, ml-dsa-87)", label)
	}
}

// RefuseUnvalidatedSignerCAKey refuses a post-quantum CA key label while the
// FIPS module is active, so a ceremony preview fails the way minting the key
// would. The classical ecdsa-p256 key runs inside the module.
func RefuseUnvalidatedSignerCAKey(label string) error {
	algorithm, err := SignerBackedCAKeyAlgorithm(label)
	if err != nil || algorithm == ECDSAP256 {
		return err
	}
	return RefuseUnvalidatedPQC(algorithm)
}

// CertificateKeyAlgorithmLabel names a certificate's public-key algorithm with
// the platform's labels (ecdsa-p256, ml-dsa-65, ...); empty for unparseable DER.
func CertificateKeyAlgorithmLabel(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	return publicKeyAlgorithmLabel(cert)
}

// ErrParentPathLengthExhausted marks a CA whose path-length constraint lets it
// sign no further CA certificate (max_path_len 0).
var ErrParentPathLengthExhausted = errors.New("crypto: parent CA path-length constraint is exhausted")

func parentPathLengthExhausted(parent *x509.Certificate) bool {
	return (parent.MaxPathLen > 0 || parent.MaxPathLenZero) && parent.MaxPathLen == 0
}

// ParentCanSignIntermediate reports, before any key is generated or any
// approval consumed, whether the CA certificate parentCertDER may sign an
// intermediate CA under its path-length constraint.
func ParentCanSignIntermediate(parentCertDER []byte) error {
	parent, err := x509.ParseCertificate(parentCertDER)
	if err != nil {
		return fmt.Errorf("crypto: parse parent CA: %w", err)
	}
	if parentPathLengthExhausted(parent) {
		return ErrParentPathLengthExhausted
	}
	return nil
}

// crossSignTemplate is everything a cross-signature says except its serial number: what is
// signed, and what the people who approve it read.
func crossSignTemplate(issuer *x509.Certificate, targetCertDER []byte) (*x509.Certificate, *x509.Certificate, error) {
	target, err := x509.ParseCertificate(targetCertDER)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: parse cross-sign target: %w", err)
	}
	if err := refuseCeremonyCertificate(target, "the cross-sign target"); err != nil {
		return nil, nil, err
	}
	if err := verifyCAUsable(target, "cross-sign target"); err != nil {
		return nil, nil, err
	}
	pathLen, hasPathLen := hierarchyCrossPathLen(target)
	issuerPathLen, issuerHasPathLen := hierarchyCrossPathLen(issuer)
	if issuerHasPathLen && issuerPathLen == 0 {
		return nil, nil, fmt.Errorf("crypto: cross-sign issuer path-length constraint is exhausted")
	}
	if issuerHasPathLen && (!hasPathLen || issuerPathLen < pathLen) {
		pathLen, hasPathLen = issuerPathLen, true
	}
	permitted := hierarchyIntersectDNS(target.PermittedDNSDomains, issuer.PermittedDNSDomains)
	if len(target.PermittedDNSDomains) > 0 && len(issuer.PermittedDNSDomains) > 0 && len(permitted) == 0 {
		return nil, nil, fmt.Errorf("crypto: cross-sign issuer and target DNS constraints do not overlap")
	}
	ekus, customEKUs, err := hierarchyIntersectCertEKUs(target, issuer)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	notBefore := target.NotBefore
	if issuer.NotBefore.After(notBefore) {
		notBefore = issuer.NotBefore
	}
	notAfter := target.NotAfter
	if issuer.NotAfter.Before(notAfter) {
		notAfter = issuer.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, nil, fmt.Errorf("crypto: cross-sign issuer and target validity windows do not overlap")
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: target.Subject, RawSubject: append([]byte(nil), target.RawSubject...),
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:              target.KeyUsage,
		BasicConstraintsValid: true, IsCA: true,
		PermittedDNSDomains: permitted,
		// C0477: critical whenever ANY name-constraint field is present, so a
		// validator cannot skip an excluded/IP/email/URI-only extension.
		PermittedDNSDomainsCritical: len(permitted) > 0 || len(target.ExcludedDNSDomains) > 0 ||
			len(target.PermittedIPRanges) > 0 || len(target.ExcludedIPRanges) > 0 ||
			len(target.PermittedEmailAddresses) > 0 || len(target.ExcludedEmailAddresses) > 0 ||
			len(target.PermittedURIDomains) > 0 || len(target.ExcludedURIDomains) > 0,
		// Carry the target's COMPLETE name-constraint set, not just permittedDNS.
		// Excluded subtrees are the half that matters most: an excluded
		// "secret.corp.example" carves a hole out of a permitted "corp.example",
		// so dropping it re-permits exactly the names the operator had carved
		// out. The IP/email/URI constraints were likewise discarded, silently
		// widening a cross-signed CA beyond the authority it was given.
		ExcludedDNSDomains:      append([]string(nil), target.ExcludedDNSDomains...),
		PermittedIPRanges:       append([]*net.IPNet(nil), target.PermittedIPRanges...),
		ExcludedIPRanges:        append([]*net.IPNet(nil), target.ExcludedIPRanges...),
		PermittedEmailAddresses: append([]string(nil), target.PermittedEmailAddresses...),
		ExcludedEmailAddresses:  append([]string(nil), target.ExcludedEmailAddresses...),
		PermittedURIDomains:     append([]string(nil), target.PermittedURIDomains...),
		ExcludedURIDomains:      append([]string(nil), target.ExcludedURIDomains...),
		ExtKeyUsage:             ekus,
		UnknownExtKeyUsage:      customEKUs,
		SubjectKeyId:            append([]byte(nil), target.SubjectKeyId...),
		AuthorityKeyId:          append([]byte(nil), issuer.SubjectKeyId...),
	}
	if hasPathLen {
		tmpl.MaxPathLen = pathLen
		tmpl.MaxPathLenZero = pathLen == 0
	}
	return tmpl, target, nil
}

func hierarchySubject(profile HierarchyCAProfile) pkix.Name {
	name := pkix.Name{CommonName: profile.CommonName}
	if profile.Organization != "" {
		name.Organization = []string{profile.Organization}
	}
	return name
}

// SubjectOrganizationPEM returns the first organization of a certificate's subject, or "" when
// it names none or cannot be read.
func SubjectOrganizationPEM(certificatePEM []byte) string {
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(cert.Subject.Organization) == 0 {
		return ""
	}
	return cert.Subject.Organization[0]
}
