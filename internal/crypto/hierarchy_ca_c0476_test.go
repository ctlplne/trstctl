// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestC0476RotationProfileKeepsAllConstraintsAndCustomEKUs(t *testing.T) {
	signer, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/8")
	root, err := SelfSignedHierarchyCA(signer, HierarchyCAProfile{
		CommonName: "pred", PermittedDNSDomains: []string{"corp.example"},
		ExcludedDNSDomains: []string{"secret.corp.example"}, PermittedIPRanges: []*net.IPNet{ipnet},
		ExcludedEmailAddresses: []string{"bad.example"}, PermittedURIDomains: []string{"corp.example"},
		MaxPathLen: 1, EKUs: []string{"1.3.6.1.4.1.99999.1"}, TTL: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := HierarchyCAProfileFromCertificate(root.CertificateDER, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	succ, err := SelfSignedHierarchyCA(signer, profile)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(succ.CertificateDER)
	if len(c.ExcludedDNSDomains) != 1 || len(c.PermittedIPRanges) != 1 || len(c.ExcludedEmailAddresses) != 1 ||
		len(c.PermittedURIDomains) != 1 || len(c.UnknownExtKeyUsage) != 1 {
		t.Fatalf("successor dropped constraints: %+v %v", c.ExcludedDNSDomains, c.UnknownExtKeyUsage)
	}
}

func TestC0477CrossSignKeepsCustomOnlyEKUAndCriticalConstraints(t *testing.T) {
	issuerSigner, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuerSigner.Destroy)
	issuer, err := SelfSignedHierarchyCA(issuerSigner, HierarchyCAProfile{
		CommonName: "iss", MaxPathLen: 1, EKUs: []string{"serverAuth", "1.3.6.1.4.1.99999.1"}, TTL: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	targetSigner, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(targetSigner.Destroy)
	target, err := SelfSignedHierarchyCA(targetSigner, HierarchyCAProfile{
		CommonName: "tgt", ExcludedDNSDomains: []string{"x.example"}, MaxPathLen: 0,
		EKUs: []string{"1.3.6.1.4.1.99999.1"}, TTL: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	crossed, err := CrossSignHierarchyCA(issuer.CertificateDER, issuerSigner, target.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(crossed.CertificateDER)
	if len(c.ExtKeyUsage) != 0 || len(c.UnknownExtKeyUsage) != 1 {
		t.Fatalf("custom-only target not kept restricted: %v %v", c.ExtKeyUsage, c.UnknownExtKeyUsage)
	}
	if !c.PermittedDNSDomainsCritical {
		t.Fatal("name constraints must be critical when only excluded subtrees are present")
	}
	// A target restricted to a custom OID the issuer lacks must not overlap.
	other, err := SelfSignedHierarchyCA(targetSigner, HierarchyCAProfile{
		CommonName: "tgt2", MaxPathLen: 0, EKUs: []string{"1.3.6.1.4.1.99999.2"}, TTL: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CrossSignHierarchyCA(issuer.CertificateDER, issuerSigner, other.CertificateDER); err == nil {
		t.Fatal("expected EKU no-overlap error")
	}
}
