// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"
)

func rawName(t *testing.T, tag int, attrs ...[2]string) []byte {
	t.Helper()
	var rdns pkix.RDNSequence
	for _, attr := range attrs {
		var oid asn1.ObjectIdentifier
		switch attr[0] {
		case "cn":
			oid = asn1.ObjectIdentifier{2, 5, 4, 3}
		case "o":
			oid = asn1.ObjectIdentifier{2, 5, 4, 10}
		}
		value := asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, Bytes: []byte(attr[1])}
		rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: oid, Value: value}})
	}
	der, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// OpenSSL writes a common name as UTF8String where this CA wrote a
// PrintableString. The string type does not matter; the characters do.
func TestNamesAreComparedByValue(t *testing.T) {
	printable := rawName(t, tagPrintableString, [2]string{"cn", "printer.example.test"}, [2]string{"o", "Example Corp"})
	utf8Name := rawName(t, tagUTF8String, [2]string{"cn", "printer.example.test"}, [2]string{"o", "Example Corp"})
	if string(printable) == string(utf8Name) {
		t.Fatal("the fixtures must differ in their encoding")
	}
	cases := []struct {
		label string
		a, b  []byte
		want  bool
	}{
		{"string type", printable, utf8Name, true},
		{"letter case", printable, rawName(t, tagUTF8String, [2]string{"cn", "Printer.Example.TEST"}, [2]string{"o", "example corp"}), false},
		{"runs of spaces", printable, rawName(t, tagUTF8String, [2]string{"cn", "printer.example.test"}, [2]string{"o", "Example  Corp"}), false},
		{"another value", printable, rawName(t, tagUTF8String, [2]string{"cn", "other.example.test"}, [2]string{"o", "Example Corp"}), false},
		{"another order", printable, rawName(t, tagUTF8String, [2]string{"o", "Example Corp"}, [2]string{"cn", "printer.example.test"}), false},
		{"a missing attribute", printable, rawName(t, tagUTF8String, [2]string{"cn", "printer.example.test"}), false},
		{"not a name", printable, []byte{0x01, 0x02}, false},
	}
	for _, c := range cases {
		if got := distinguishedNamesEqual(c.a, c.b); got != c.want {
			t.Errorf("%s: equal = %v, want %v", c.label, got, c.want)
		}
	}
}

func TestIdentityMismatchNamesWhatDiffers(t *testing.T) {
	request := enrollmentIdentity{subject: rawName(t, tagUTF8String, [2]string{"cn", "a.example.test"})}
	authority := rawName(t, tagPrintableString, [2]string{"cn", "b.example.test"})
	err := request.bind(&x509.Certificate{RawSubject: authority}, true, true)
	if err == nil || !strings.Contains(err.Error(), "CN=a.example.test") || !strings.Contains(err.Error(), "CN=b.example.test") {
		t.Fatalf("err = %v, want both subjects named", err)
	}
}

// A device that renews with `openssl req -subj /CN=est-client` sends the common
// name as a UTF8String, while the certificate this CA issued carries it as a
// PrintableString. That renewal must bind; a different name must not.
func TestRenewalRequestFromAnotherToolBindsToTheIssuedCertificate(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := SelfSignedCACert(caKey, "binding test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(deviceKey.Destroy)
	csr, err := CreateCertificateRequest(CertificateRequestTemplate{CommonName: "est-client"}, deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := SignLeafFromCSR(caDER, caKey, csr, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}

	signer, err := newX509Signer(deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	opensslStyle := func(commonName string) []byte {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			RawSubject: rawName(t, tagUTF8String, [2]string{"cn", commonName}),
		}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	if err := CSRBoundToTLSClientIdentity(state, opensslStyle("est-client")); err != nil {
		t.Fatalf("a renewal for the same name in another string type: %v", err)
	}
	err = CSRBoundToTLSClientIdentity(state, opensslStyle("other-client"))
	if !errors.Is(err, ErrCSRNotBoundToIdentity) || !strings.Contains(err.Error(), "CN=other-client") || !strings.Contains(err.Error(), "CN=est-client") {
		t.Fatalf("a renewal for another name: err = %v, want a refusal naming both subjects", err)
	}
}
