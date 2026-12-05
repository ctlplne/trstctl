// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

type deliveredLeafCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newDeliveredLeafCA(t *testing.T, name string, parent *deliveredLeafCA) *deliveredLeafCA {
	t.Helper()
	ca, err := buildDeliveredLeafCA(name, parent)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func buildDeliveredLeafCA(name string, parent *deliveredLeafCA) (*deliveredLeafCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issuer, issuerKey := template, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &deliveredLeafCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func (ca *deliveredLeafCA) leaf(t *testing.T, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	leaf, err := ca.buildLeaf(mutate)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func (ca *deliveredLeafCA) buildLeaf(mutate func(*x509.Certificate)) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	mutate(template)
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// A host that pins its own roots and names installs only a certificate that
// chains to one of those roots and names nothing outside its lists. This is
// the host owner's rule; whoever runs the control plane cannot widen it.
func TestCheckDeliveredLeafEnforcesTheHostsOwnRootsAndNames(t *testing.T) {
	root := newDeliveredLeafCA(t, "customer root", nil)
	issuing := newDeliveredLeafCA(t, "customer issuing", root)
	foreign := newDeliveredLeafCA(t, "operator root", nil)
	policy := DeliveredLeafPolicy{PinnedRootsPEM: root.pem,
		AllowedDNSNames:    []string{"app-1.example.test", "*.payments.example.test"},
		AllowedIPRanges:    []string{"10.20.0.0/16"},
		AllowedURIPrefixes: []string{"spiffe://example.test/ns/payments/"}}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	spiffe := func(path string) []*url.URL {
		u, err := url.Parse("spiffe://example.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		return []*url.URL{u}
	}
	otherName, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
		Bytes: []byte{0x06, 0x03, 0x2a, 0x03, 0x04, 0xa0, 0x03, 0x0c, 0x01, 0x78}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ca     *deliveredLeafCA
		mutate func(*x509.Certificate)
		refuse string
	}{
		"exact name": {issuing, func(c *x509.Certificate) { c.DNSNames = []string{"APP-1.example.test"} }, ""},
		"name under a pattern": {issuing, func(c *x509.Certificate) {
			c.DNSNames = []string{"api.eu.payments.example.test", "*.payments.example.test"}
		}, ""},
		"address in a range": {issuing, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.20.3.4")} }, ""},
		"workload identity":  {issuing, func(c *x509.Certificate) { c.URIs = spiffe("/ns/payments/sa/api") }, ""},
		"common name only":   {issuing, func(c *x509.Certificate) { c.Subject.CommonName = "app-1.example.test" }, ""},

		"another root": {foreign, func(c *x509.Certificate) { c.DNSNames = []string{"app-1.example.test"} },
			"does not chain to a root this host pins"},
		"a name the host does not allow": {issuing, func(c *x509.Certificate) {
			c.DNSNames = []string{"app-1.example.test", "admin.example.test"}
		}, `"admin.example.test"`},
		"the pattern's own apex": {issuing, func(c *x509.Certificate) { c.DNSNames = []string{"payments.example.test"} },
			`"payments.example.test"`},
		"a suffix look-alike": {issuing, func(c *x509.Certificate) { c.DNSNames = []string{"evilpayments.example.test"} },
			`"evilpayments.example.test"`},
		"a wildcard wider than the exact name": {issuing, func(c *x509.Certificate) { c.DNSNames = []string{"*.example.test"} },
			`"*.example.test"`},
		"an address outside the range": {issuing, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.21.0.1")} },
			"10.21.0.1"},
		"another namespace's identity": {issuing, func(c *x509.Certificate) { c.URIs = spiffe("/ns/admin/sa/root") },
			"spiffe://example.test/ns/admin/sa/root"},
		"a mail address": {issuing, func(c *x509.Certificate) {
			c.DNSNames = []string{"app-1.example.test"}
			c.EmailAddresses = []string{"root@example.test"}
		}, "mail address"},
		"an otherName": {issuing, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: otherName}}
		}, "name form"},
		"a common name the host does not allow": {issuing, func(c *x509.Certificate) { c.Subject.CommonName = "administrator" },
			`"administrator"`},
		"an expired certificate": {issuing, func(c *x509.Certificate) {
			c.DNSNames = []string{"app-1.example.test"}
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}, "does not chain"},
		"a CA certificate": {issuing, func(c *x509.Certificate) {
			c.DNSNames = []string{"app-1.example.test"}
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		}, "CA certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			chain := append(tc.ca.leaf(t, tc.mutate), issuing.pem...)
			err := CheckDeliveredLeaf(chain, policy, time.Now())
			if tc.refuse == "" {
				if err != nil {
					t.Fatalf("an allowed certificate was refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refuse) {
				t.Fatalf("err = %v, want a refusal naming %q", err, tc.refuse)
			}
		})
	}

	// Without the intermediate the chain cannot reach the pinned root.
	if err := CheckDeliveredLeaf(issuing.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"app-1.example.test"} }), policy, time.Now()); err == nil {
		t.Fatal("a leaf with no path to the pinned root was accepted")
	}
}

func TestDeliveredLeafPolicyRefusesWhatItCannotEnforce(t *testing.T) {
	root := newDeliveredLeafCA(t, "root", nil)
	leaf := root.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"app.example.test"} })
	for name, policy := range map[string]DeliveredLeafPolicy{
		"no roots":          {AllowedDNSNames: []string{"app.example.test"}},
		"a leaf as a root":  {PinnedRootsPEM: leaf, AllowedDNSNames: []string{"app.example.test"}},
		"not PEM":           {PinnedRootsPEM: []byte("roots"), AllowedDNSNames: []string{"app.example.test"}},
		"no names":          {PinnedRootsPEM: root.pem},
		"a bare wildcard":   {PinnedRootsPEM: root.pem, AllowedDNSNames: []string{"*."}},
		"an inner wildcard": {PinnedRootsPEM: root.pem, AllowedDNSNames: []string{"app.*.example.test"}},
		"a bad range":       {PinnedRootsPEM: root.pem, AllowedIPRanges: []string{"10.0.0.1"}},
		"a bare URI scheme": {PinnedRootsPEM: root.pem, AllowedURIPrefixes: []string{"spiffe://"}},
	} {
		if err := policy.Validate(); err == nil {
			t.Errorf("%s: an unenforceable policy was accepted", name)
		}
	}
}

func FuzzCheckDeliveredLeaf(f *testing.F) {
	root, err := buildDeliveredLeafCA("root", nil)
	if err != nil {
		f.Fatal(err)
		return
	}
	seed, err := root.buildLeaf(func(c *x509.Certificate) { c.DNSNames = []string{"app.example.test"} })
	if err != nil {
		f.Fatal(err)
		return
	}
	policy := DeliveredLeafPolicy{PinnedRootsPEM: root.pem, AllowedDNSNames: []string{"*.example.test"}}
	f.Add(seed)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, chain []byte) {
		_ = CheckDeliveredLeaf(chain, policy, time.Now())
		_ = DeliveredLeafPolicy{PinnedRootsPEM: chain, AllowedDNSNames: []string{"a.example.test"}}.Validate()
	})
}
