// SPDX-License-Identifier: BUSL-1.1

package certinfo

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- certificate store thumbprints use SHA-1 as an identifier
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCertificateReadersPreferExactDER(t *testing.T) {
	innerPEM, _ := testCert(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now().Add(-time.Hour)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(777), Subject: pkix.Name{CommonName: "outer.example.test",
			Organization: []string{"public certificate text\n" + string(innerPEM)}},
		DNSNames: []string{"outer.example.test"}, NotBefore: begin, NotAfter: begin.Add(time.Hour * 24),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(der, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Fatal("fixture does not contain the expected certificate text")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.CheckSignatureFrom(cert) != nil {
		t.Fatalf("outer certificate does not verify: %v", err)
	}
	info, err := Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	if info.SerialNumber != "309" || info.SHA256Fingerprint != hex.EncodeToString(sum[:]) || info.CommonName != "outer.example.test" {
		t.Fatalf("metadata differs from exact DER: serial=%q fingerprint=%q subject=%q", info.SerialNumber, info.SHA256Fingerprint, info.CommonName)
	}
	leaf, err := LeafDER(der)
	if err != nil || !bytes.Equal(leaf, der) {
		t.Fatalf("leaf differs from exact DER: %v", err)
	}
	if err := VerifyHostname(der, "outer.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyHostname(der, "svc.acme.test"); err == nil {
		t.Fatal("hostname checked against a different certificate")
	}
	sha1Sum := sha1.Sum(der) // #nosec G401 -- verify the certificate store identifier
	thumbprint, err := Thumbprint(der)
	if err != nil || thumbprint != strings.ToUpper(hex.EncodeToString(sha1Sum[:])) {
		t.Fatalf("thumbprint differs from exact DER: %q %v", thumbprint, err)
	}
	canonical, err := canonicalJWK(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keySum := sha256.Sum256([]byte(canonical))
	keyThumbprint, err := PublicKeyJWKThumbprint(der)
	if err != nil || keyThumbprint != base64.RawURLEncoding.EncodeToString(keySum[:]) {
		t.Fatalf("public key differs from exact DER: %q %v", keyThumbprint, err)
	}
}

func TestCertificateReadersRequireLeadingPEMEnvelope(t *testing.T) {
	pemBytes, der := testCert(t)
	if info, err := Inspect(pemBytes); err != nil || info.SerialNumber != "3039" {
		t.Fatalf("leading PEM was not accepted: %+v %v", info, err)
	}
	if leaf, err := LeafDER(pemBytes); err != nil || !bytes.Equal(leaf, der) {
		t.Fatalf("leading PEM leaf changed: %v", err)
	}
	withPrefix := append([]byte("unrelated text\n"), pemBytes...)
	for name, read := range map[string]func([]byte) error{
		"inspect":        func(raw []byte) error { _, err := Inspect(raw); return err },
		"leaf":           func(raw []byte) error { _, err := LeafDER(raw); return err },
		"hostname":       func(raw []byte) error { return VerifyHostname(raw, "svc.acme.test") },
		"thumbprint":     func(raw []byte) error { _, err := Thumbprint(raw); return err },
		"key thumbprint": func(raw []byte) error { _, err := PublicKeyJWKThumbprint(raw); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := read(withPrefix); err == nil {
				t.Fatal("accepted a PEM envelope with unrelated leading text")
			}
		})
	}
	if _, err := x509.ParseCertificate(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err == nil {
		t.Fatal("fixture unexpectedly parses as DER")
	}
}

func FuzzCertificateReadersPreserveExactDER(f *testing.F) {
	_, der, err := newTestCert()
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(der)
	f.Add([]byte("not a certificate"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return
		}
		info, err := Inspect(raw)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cert.Raw)
		if info.SHA256Fingerprint != hex.EncodeToString(sum[:]) || info.SerialNumber != cert.SerialNumber.Text(16) {
			t.Fatal("certificate identity differs from exact DER")
		}
		leaf, err := LeafDER(raw)
		if err != nil || !bytes.Equal(leaf, cert.Raw) {
			t.Fatal("certificate bytes differ from exact DER")
		}
	})
}
