// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"
	"time"
)

// TestC0555SignerEnforcesIssuerNameConstraints proves a leaf outside the issuing
// CA's own subtrees is refused even when the profile carries no SAN lists.
func TestC0555SignerEnforcesIssuerNameConstraints(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/8")
	ca, err := SelfSignedHierarchyCA(caKey, HierarchyCAProfile{
		CommonName: "C0555 CA", PermittedDNSDomains: []string{"corp.example"},
		ExcludedDNSDomains: []string{"secret.corp.example"}, PermittedIPRanges: []*net.IPNet{ipnet},
		PermittedEmailAddresses: []string{"corp.example"}, PermittedURIDomains: []string{"corp.example"},
		MaxPathLen: 0, TTL: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer reqKey.Destroy()
	adapter, err := newX509Signer(reqKey)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(tmpl x509.CertificateRequest) []byte {
		tmpl.Subject = pkix.Name{CommonName: "x"}
		der, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, adapter)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	good, _ := url.Parse("spiffe://corp.example/a")
	bad, _ := url.Parse("spiffe://evil.example/a")
	cases := []struct {
		name string
		tmpl x509.CertificateRequest
		ok   bool
	}{
		{"permitted dns", x509.CertificateRequest{DNSNames: []string{"a.corp.example"}}, true},
		{"outside dns", x509.CertificateRequest{DNSNames: []string{"a.other.example"}}, false},
		{"excluded dns", x509.CertificateRequest{DNSNames: []string{"a.secret.corp.example"}}, false},
		{"outside ip", x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}, false},
		{"outside email", x509.CertificateRequest{EmailAddresses: []string{"a@other.example"}}, false},
		{"permitted uri", x509.CertificateRequest{URIs: []*url.URL{good}}, true},
		{"outside uri", x509.CertificateRequest{URIs: []*url.URL{bad}}, false},
	}
	for _, c := range cases {
		_, err := SignLeafFromCSRWithProfile(ca.CertificateDER, caKey, mk(c.tmpl), time.Hour, LeafProfile{})
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.ok && (err == nil || !IsLeafProfileViolation(err)) {
			t.Errorf("%s: want leaf profile violation, got %v", c.name, err)
		}
	}
}
