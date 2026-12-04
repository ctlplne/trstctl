// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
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
		tmpl.Subject = pkix.Name{CommonName: "x.corp.example"}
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

// TestC0555DirectoryNameAndSubjectCN covers the directoryName subtrees and the
// subject CN, which crypto/x509 does not check for the signer.
func TestC0555DirectoryNameAndSubjectCN(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	adapter, err := newX509Signer(caKey)
	if err != nil {
		t.Fatal(err)
	}
	dn := func(o string) asn1.RawValue {
		name := pkix.Name{Organization: []string{o}}.ToRDNSequence()
		der, err := asn1.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: der}
	}
	subtree := func(tag int, o string) asn1.RawValue {
		base, _ := asn1.Marshal(dn(o))
		st, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: base})
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: st}
	}
	p, _ := asn1.Marshal(subtree(0, "Corp"))
	body := p
	val, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "C0555 DN CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:        x509.KeyUsageCertSign,
		ExtraExtensions: []pkix.Extension{{Id: oidNameConstraints, Critical: true, Value: val}},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, adapter.Public(), adapter)
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer reqKey.Destroy()
	ra, err := newX509Signer(reqKey)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(sub pkix.Name) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: sub}, ra)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, c := range []struct {
		name string
		sub  pkix.Name
		ok   bool
	}{
		{"inside subtree", pkix.Name{Organization: []string{"Corp"}, CommonName: "svc"}, true},
		{"outside subtree", pkix.Name{Organization: []string{"Evil"}, CommonName: "svc"}, false},
		{"no organization", pkix.Name{CommonName: "svc"}, false},
	} {
		_, err := SignLeafFromCSRWithProfile(caDER, caKey, mk(c.sub), time.Hour, LeafProfile{})
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.ok && (err == nil || !IsLeafProfileViolation(err)) {
			t.Errorf("%s: want leaf profile violation, got %v", c.name, err)
		}
	}
}

// TestC0555SubjectCNHostnameChecked holds a host-name subject CN (dotted or a
// single label) to the DNS subtrees; a CN with spaces is not a host name.
func TestC0555SubjectCNHostnameChecked(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	ca, err := SelfSignedHierarchyCA(caKey, HierarchyCAProfile{
		CommonName: "C0555 CN CA", PermittedDNSDomains: []string{"corp.example"}, MaxPathLen: 0, TTL: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer reqKey.Destroy()
	ra, err := newX509Signer(reqKey)
	if err != nil {
		t.Fatal(err)
	}
	for cn, ok := range map[string]bool{"a.corp.example": true, "a.evil.example": false, "plain-name": false, "Plain Name": true, "svc.local": false, "a.corp.example.": true} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, ra)
		if err != nil {
			t.Fatal(err)
		}
		_, err = SignLeafFromCSRWithProfile(ca.CertificateDER, caKey, der, time.Hour, LeafProfile{})
		if ok && err != nil {
			t.Errorf("%s: refused: %v", cn, err)
		}
		if !ok && (err == nil || !IsLeafProfileViolation(err)) {
			t.Errorf("%s: want violation, got %v", cn, err)
		}
	} // A client-only leaf: a single-label CN is a person or workload name, a
	// dotted one is still a host name.
	client := LeafProfile{AllowedExtKeyUsage: []string{"clientAuth"}}
	for cn, ok := range map[string]bool{"alice": true, "svc.local": false, "a.corp.example": true} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, ra)
		if err != nil {
			t.Fatal(err)
		}
		_, err = SignLeafFromCSRWithProfile(ca.CertificateDER, caKey, der, time.Hour, client)
		if ok && err != nil {
			t.Errorf("client %s: refused: %v", cn, err)
		}
		if !ok && (err == nil || !IsLeafProfileViolation(err)) {
			t.Errorf("client %s: want violation, got %v", cn, err)
		}
	}
}
