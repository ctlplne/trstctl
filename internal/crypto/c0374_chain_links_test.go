// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

type c0374Cert struct {
	key *ecdsa.PrivateKey
	der []byte
}

func c0374Make(t *testing.T, cn string, ca bool, notBefore time.Time, parent *c0374Cert) c0374Cert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notBefore.Add(48 * time.Hour),
		IsCA: ca, BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	issuerTpl, issuerKey := tpl, key
	if parent != nil {
		p, err := x509.ParseCertificate(parent.der)
		if err != nil {
			t.Fatal(err)
		}
		issuerTpl, issuerKey = p, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuerTpl, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return c0374Cert{key: key, der: der}
}

// TestC0374ChainLinksMustSignEachOther proves an attached chain is refused when
// a certificate is not signed by the next, the issuer is not a CA, or the leaf
// is not yet valid.
func TestC0374ChainLinksMustSignEachOther(t *testing.T) {
	now := time.Now()
	root := c0374Make(t, "root", true, now.Add(-time.Hour), nil)
	leaf := c0374Make(t, "leaf", false, now.Add(-time.Hour), &root)
	if err := VerifyCertificateChainLinks([][]byte{leaf.der, root.der}, now); err != nil {
		t.Fatalf("a signed chain was refused: %v", err)
	}
	if err := VerifyCertificateChainLinks([][]byte{leaf.der}, now); err != nil {
		t.Fatalf("a leaf alone was refused: %v", err)
	}
	stranger := c0374Make(t, "stranger", true, now.Add(-time.Hour), nil)
	if err := VerifyCertificateChainLinks([][]byte{leaf.der, stranger.der}, now); err == nil {
		t.Fatal("a chain whose next certificate did not sign the leaf was accepted")
	}
	if err := VerifyCertificateChainLinks([][]byte{root.der, leaf.der}, now); err == nil {
		t.Fatal("a reversed chain was accepted")
	}
	plain := c0374Make(t, "plain", false, now.Add(-time.Hour), &root)
	under := c0374Make(t, "under", false, now.Add(-time.Hour), &plain)
	if err := VerifyCertificateChainLinks([][]byte{under.der, plain.der, root.der}, now); err == nil {
		t.Fatal("a chain with a non-CA issuer was accepted")
	}
	future := c0374Make(t, "future", false, now.Add(time.Hour), &root)
	if err := VerifyCertificateChainLinks([][]byte{future.der, root.der}, now); err == nil {
		t.Fatal("a leaf valid only in the future was accepted")
	}
	if err := VerifyCertificateChainLinks([][]byte{{1, 2, 3}}, now); err == nil {
		t.Fatal("garbage was accepted")
	}
}
