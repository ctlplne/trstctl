// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
)

// M0038: the opaque CSR inspector refuses an oversized RSA modulus up front.
func TestM0038InspectOpaqueCSRRefusesOversizedRSA(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "large.example"}}, private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InspectOpaqueCSR(csr); err != nil {
		t.Fatalf("2048-bit request refused: %v", err)
	}
	var outer rsaAdmissionCSR
	if _, err := asn1.Unmarshal(csr, &outer); err != nil {
		t.Fatal(err)
	}
	var info rsaAdmissionCSRInfo
	if _, err := asn1.Unmarshal(outer.Info.FullBytes, &info); err != nil {
		t.Fatal(err)
	}
	huge := &rsa.PublicKey{N: new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 9000), big.NewInt(1)), E: 65537}
	spki, err := x509.MarshalPKIXPublicKey(huge)
	if err != nil {
		t.Fatal(err)
	}
	info.PublicKey = asn1.RawValue{FullBytes: spki}
	infoDER, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	outer.Info = asn1.RawValue{FullBytes: infoDER}
	if csr, err = asn1.Marshal(outer); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectOpaqueCSR(csr); err == nil || !strings.Contains(err.Error(), "8192") {
		t.Fatalf("oversized modulus not refused: %v", err)
	}
}
