// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// Some systems log a person in by an email address or a user ID in the subject,
// and C programs end a name at a zero byte. What approves a certificate has to
// see the one and refuse the other.
func TestSignContentNamesEverySubjectAttribute(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	read := func(subject pkix.Name, dns ...string) (SignContent, error) {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, DNSNames: dns, NotBefore: now, NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(certificate.RawTBSCertificate)
		return ReadSignContent(SignIntent{KeyHandle: "ca", Hash: SHA256, Digest: digest[:]}.WithMessage(certificate.RawTBSCertificate), now)
	}
	userID := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	content, err := read(pkix.Name{CommonName: "web.example.test", Country: []string{"US"}, Locality: []string{"Austin"}, Organization: []string{"Example"},
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: userID, Value: "root"}}}, "web.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(content.Attributes, []string{userID.String()}) || !slices.Equal(content.Organizations, []string{"Example"}) {
		t.Fatalf("attributes = %q, organizations = %q", content.Attributes, content.Organizations)
	}
	for name, subject := range map[string]string{"bank.example\x00.example.test": "web", "bank.example .example.test": "web", "web.example.test": "ro\x00ot"} {
		if _, err := read(pkix.Name{CommonName: subject}, name); err == nil || !strings.Contains(err.Error(), "character") {
			t.Errorf("name %q, subject %q = %v, want a refusal", name, subject, err)
		}
	}
}
