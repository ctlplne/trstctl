// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Minting a delegated edge CA (epic B6).
//
// This is the one place the platform hands a signing capability to a host it
// cannot reach. The certificate minted here is what an air-gapped segment uses
// to issue locally, so every bound that makes the delegation defensible has to
// be applied HERE, at mint time — an edge host cannot be asked to constrain
// itself, and a constraint added later cannot reach a CA already in the field.
//
// The default CA lifetime is five years. For a delegated edge CA that would be
// absurd: the whole argument for delegating is that the grant expires on its
// own while nobody is watching. So this path refuses to use the general
// default and requires a short one.

const (
	// maxEdgeCATTL bounds a delegated CA's life. Beyond a few weeks the
	// "temporary delegation" story stops being true, and a key on an
	// unreachable box becomes permanent by default.
	maxEdgeCATTL = 30 * 24 * time.Hour
	// defaultEdgeCATTL is used when a caller does not choose. Deliberately
	// short: an operator who did not think about lifetime gets the safe answer,
	// not the convenient one.
	defaultEdgeCATTL = 7 * 24 * time.Hour
)

// EdgeCARequest is a request to mint a delegated CA for one segment.
type EdgeCARequest struct {
	CommonName string
	// PermittedDNSDomains scopes what the edge CA may issue. REQUIRED — an
	// unconstrained delegated CA is a second root on a box nobody can reach.
	PermittedDNSDomains []string
	ExcludedDNSDomains  []string
	TTL                 time.Duration
}

// EdgeReportedLeaf is what the brain can verify about a leaf an edge host
// reports having issued: its identity and names, after the signature has been
// checked against the delegated CA that supposedly issued it.
type EdgeReportedLeaf struct {
	SerialHex             string
	Subject               string
	CommonName            string
	SubjectOnlyCommonName bool
	DNSNames              []string
	IPSANs                []net.IP
	EmailSANs             []string
	URISANs               []string
	// OtherSANTags are the GeneralName tags in the subject alternative name
	// that are not dNSName, iPAddress, rfc822Name or URI: otherName (0),
	// x400Address (3), directoryName (4), ediPartyName (5), registeredID (8)
	// (C0404). Go's parser drops them, and the delegated CA's name
	// constraints cannot bound them.
	OtherSANTags []int
	ExtKeyUsages []string
	NotBefore    time.Time
	NotAfter     time.Time
	DER          []byte
}

// InspectEdgeReportedLeaf parses a reported leaf and verifies its signature
// against the delegated CA's certificate. A leaf that does not chain is an
// error, not a record: reconciling it under this delegation would let anyone
// stuff another delegation's ledger with certificates it never issued.
func InspectEdgeReportedLeaf(delegationCertDER, leafDER []byte) (EdgeReportedLeaf, error) {
	delegation, err := x509.ParseCertificate(delegationCertDER)
	if err != nil {
		return EdgeReportedLeaf{}, fmt.Errorf("crypto: parse delegated CA certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return EdgeReportedLeaf{}, fmt.Errorf("crypto: parse reported leaf: %w", err)
	}
	if err := leaf.CheckSignatureFrom(delegation); err != nil {
		return EdgeReportedLeaf{}, fmt.Errorf("crypto: reported leaf was not issued by this delegated CA: %w", err)
	}
	ekus, err := extKeyUsageNamesFromExtensions(leaf.Extensions)
	if err != nil {
		return EdgeReportedLeaf{}, fmt.Errorf("crypto: parse reported leaf usages: %w", err)
	}
	uriNames := make([]string, 0, len(leaf.URIs))
	for _, uri := range leaf.URIs {
		uriNames = append(uriNames, uri.String())
	}
	cnCount := 0
	onlyCN := true
	for _, name := range leaf.Subject.Names {
		if name.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
			cnCount++
		} else {
			onlyCN = false
		}
	}
	otherTags, err := otherSANTags(leaf.Extensions)
	if err != nil {
		return EdgeReportedLeaf{}, fmt.Errorf("crypto: parse reported leaf subject alternative names: %w", err)
	}
	return EdgeReportedLeaf{
		OtherSANTags:          otherTags,
		SerialHex:             leaf.SerialNumber.Text(16),
		Subject:               leaf.Subject.String(),
		CommonName:            leaf.Subject.CommonName,
		SubjectOnlyCommonName: onlyCN && cnCount <= 1,
		DNSNames:              append([]string(nil), leaf.DNSNames...),
		IPSANs:                append([]net.IP(nil), leaf.IPAddresses...),
		EmailSANs:             append([]string(nil), leaf.EmailAddresses...),
		URISANs:               uriNames,
		ExtKeyUsages:          ekus,
		NotBefore:             leaf.NotBefore,
		NotAfter:              leaf.NotAfter,
		DER:                   append([]byte(nil), leafDER...),
	}, nil
}

// CheckEdgeReportedLeaf applies the segment's grant to every identity and
// purpose in a certificate signed by the delegated key. Reconcile needs this
// check even for a certificate that cannot chain for an honest relying party:
// the journal must flag a signer that stepped outside its grant.
func CheckEdgeReportedLeaf(c EdgeConstraints, leaf EdgeReportedLeaf) error {
	if err := CheckEdgeIssuance(c, leaf.DNSNames, leaf.IPSANs, leaf.NotBefore); err != nil {
		return err
	}
	if !leaf.SubjectOnlyCommonName {
		return edgeError{"crypto: reported edge leaf subject contains attributes outside the DNS delegation"}
	}
	if leaf.CommonName != "" {
		if err := checkEdgeDNS(c, leaf.CommonName); err != nil {
			return fmt.Errorf("crypto: reported edge leaf subject common name: %w", err)
		}
	}
	if len(leaf.URISANs) != 0 {
		return edgeError{fmt.Sprintf("crypto: reported edge leaf carries URI identities outside the DNS delegation: %v", leaf.URISANs)}
	}
	if len(leaf.EmailSANs) != 0 {
		return edgeError{fmt.Sprintf("crypto: reported edge leaf carries email identities outside the DNS delegation: %v", leaf.EmailSANs)}
	}
	if len(leaf.OtherSANTags) != 0 {
		return edgeError{fmt.Sprintf("crypto: reported edge leaf carries non-DNS name forms (GeneralName tags %v) outside the DNS delegation", leaf.OtherSANTags)}
	}
	if len(leaf.ExtKeyUsages) == 0 {
		return edgeError{"crypto: reported edge leaf has no bounded TLS extended key usage"}
	}
	for _, eku := range leaf.ExtKeyUsages {
		if eku != "serverAuth" && eku != "clientAuth" {
			return edgeError{fmt.Sprintf("crypto: reported edge leaf usage %q is outside the TLS delegation", eku)}
		}
	}
	return nil
}

// EdgeAttestationChallenge derives the challenge an edge host's TPM
// attestation must sign to receive a delegated CA. It binds the attestation to
// this tenant, this segment, and THIS key (via the CSR bytes): an attestation
// captured for one segment cannot be replayed to widen another, and an
// attestation over someone else's key vouches for nothing. Both the brain and
// the agent derive it independently — it never travels.
func EdgeAttestationChallenge(tenantID, segmentID string, csrDER []byte) []byte {
	material := make([]byte, 0, len(tenantID)+len(segmentID)+len(csrDER)+32)
	material = append(material, []byte("trstctl-edge-delegation\x00")...)
	material = append(material, []byte(tenantID)...)
	material = append(material, 0)
	material = append(material, []byte(segmentID)...)
	material = append(material, 0)
	material = append(material, csrDER...)
	return SHA256Sum(material)
}

// MintDelegatedEdgeCAFromCSR is MintDelegatedEdgeCA for the served flow: the
// edge host generated its key locally (ideally in hardware) and sent only a
// CSR, so the delegated key never travels. The CSR's self-signature is the
// proof of possession; the certificate's contents come from the REQUEST the
// operator's policy built, never from the CSR's own asks — an edge host does
// not get to choose its own scope.
func MintDelegatedEdgeCAFromCSR(parentCertDER []byte, parentSigner DigestSigner, csrDER []byte, req EdgeCARequest) (IssuedHierarchyCA, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: parse edge CA CSR: %w", err)
	}
	if err := ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return IssuedHierarchyCA{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: verify edge CA CSR signature: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: marshal edge CA CSR public key: %w", err)
	}
	if strings.TrimSpace(req.CommonName) == "" {
		req.CommonName = csr.Subject.CommonName
	}
	return MintDelegatedEdgeCA(parentCertDER, parentSigner, PublicKey{DER: pubDER}, req)
}

// MintDelegatedEdgeCA signs a name-constrained, short-lived delegated CA under
// the parent, using the parent's signer.
//
// The refusals are the product. Each one exists because the alternative is a
// signing key outside the isolated signer with a bound somebody forgot:
//   - NO CONSTRAINTS is refused outright. This is the difference between a
//     delegated CA and a second root.
//   - a TTL beyond the ceiling is refused rather than clamped. Silently
//     shortening what an operator asked for would leave them believing the
//     edge CA lives longer than it does, and planning renewals around a date
//     that is wrong.
//   - PATH LENGTH is pinned to zero: an edge CA may issue leaves and may never
//     mint another CA. A delegated CA that can delegate is an unbounded tree
//     rooted on an unreachable host.
func MintDelegatedEdgeCA(parentCertDER []byte, parentSigner DigestSigner, childPublic PublicKey, req EdgeCARequest) (IssuedHierarchyCA, error) {
	if len(req.PermittedDNSDomains) == 0 {
		return IssuedHierarchyCA{}, fmt.Errorf(
			"crypto: refusing to mint a delegated edge CA with no name constraints; that is not a " +
				"delegation, it is a second root on a host nobody can reach")
	}
	for _, d := range req.PermittedDNSDomains {
		if strings.TrimSpace(d) == "" {
			return IssuedHierarchyCA{}, fmt.Errorf(
				"crypto: a blank permitted domain would widen the constraint to everything")
		}
	}
	if strings.TrimSpace(req.CommonName) == "" {
		return IssuedHierarchyCA{}, fmt.Errorf("crypto: a delegated edge CA needs a common name")
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultEdgeCATTL
	}
	if ttl > maxEdgeCATTL {
		// Refused, not clamped: an operator told a shorter lifetime than they
		// asked for would plan renewals around a date that is wrong.
		return IssuedHierarchyCA{}, fmt.Errorf(
			"crypto: %s exceeds the %s ceiling for a delegated edge CA. The short life IS the "+
				"bound that makes delegating a signing key defensible; a longer one makes the key "+
				"permanent on a box nobody can reach", ttl, maxEdgeCATTL)
	}
	return SignIntermediateHierarchyCA(parentCertDER, parentSigner, childPublic, HierarchyCAProfile{
		CommonName:          strings.TrimSpace(req.CommonName),
		PermittedDNSDomains: append([]string(nil), req.PermittedDNSDomains...),
		ExcludedDNSDomains:  append([]string(nil), req.ExcludedDNSDomains...),
		// No edge segment policy grants IP, email or URI identities. Carry
		// exclusions in the certificate because a host holding this key can
		// bypass the agent's local issuance checks.
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero.To16(), Mask: net.CIDRMask(0, 128)},
		},
		PermittedEmailAddresses: []string{""},
		ExcludedEmailAddresses:  []string{""},
		PermittedURIDomains:     []string{""},
		ExcludedURIDomains:      []string{""},
		// An edge CA issues leaves and never another CA.
		MaxPathLen: 0,
		EKUs:       []string{"serverAuth", "clientAuth"},
		TTL:        ttl,
	})
}

// CountOtherSubjectNames counts the names in a certificate's subject alternative
// name that are not a DNS name, IP address, mail address or URI, so that a caller
// that compares names knows of the ones it did not read.
func CountOtherSubjectNames(certDER []byte) (int, error) {
	certificate, err := x509.ParseCertificate(certDER)
	if err != nil {
		return 0, fmt.Errorf("crypto: parse certificate: %w", err)
	}
	tags, err := otherSANTags(certificate.Extensions)
	return len(tags), err
}

// otherSANTags returns the GeneralName tags of the raw subjectAltName that
// are none of dNSName (2), iPAddress (7), rfc822Name (1) or URI (6).
func otherSANTags(exts []pkix.Extension) ([]int, error) {
	var tags []int
	for _, ext := range exts {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var seq asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &seq); err != nil || len(rest) != 0 || !seq.IsCompound || seq.Tag != asn1.TagSequence {
			return nil, errors.New("malformed subjectAltName")
		}
		body := seq.Bytes
		for len(body) > 0 {
			var name asn1.RawValue
			rest, err := asn1.Unmarshal(body, &name)
			if err != nil {
				return nil, errors.New("malformed subjectAltName")
			}
			body = rest
			if name.Class != asn1.ClassContextSpecific {
				return nil, errors.New("malformed subjectAltName")
			}
			switch name.Tag {
			case 1, 2, 6, 7:
			default:
				tags = append(tags, name.Tag)
			}
		}
	}
	return tags, nil
}
