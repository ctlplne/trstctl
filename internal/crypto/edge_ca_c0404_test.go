// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// C0404: reconcile sees a non-DNS GeneralName (otherName, directoryName) in a
// reported leaf's subject alternative name, which Go's parser drops, and flags
// the leaf as outside the DNS delegation.
func TestC0404ReportedLeafWithOtherNameSANIsFlagged(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edge"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// SAN: dNSName [2] ok.example, otherName [0] (a UPN-shaped value).
	other := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x06, 0x03, 0x2a, 0x03, 0x04, 0xa0, 0x05, 0x0c, 0x03, 'a', 'b', 'c'}}
	dns := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("ok.example")}
	san, err := asn1.Marshal([]asn1.RawValue{dns, other})
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ok.example"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := InspectEdgeReportedLeaf(caDER, leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.OtherSANTags) != 1 || got.OtherSANTags[0] != 0 {
		t.Fatalf("other SAN tags = %v", got.OtherSANTags)
	}
	if err := CheckEdgeReportedLeaf(EdgeConstraints{PermittedDNSDomains: []string{"ok.example"}}, got); err == nil || !strings.Contains(err.Error(), "non-DNS") {
		t.Fatalf("a leaf with an otherName identity was recorded as within the delegation: %v", err)
	}
}
