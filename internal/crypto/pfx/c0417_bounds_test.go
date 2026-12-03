// SPDX-License-Identifier: BUSL-1.1

package pfx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

func c0417Mustmarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func c0417Explicit0(t *testing.T, inner []byte) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: c0417Mustmarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner})}
}

// c0417File is a MAC-less PKCS#12 file holding the given bags.
func c0417File(t *testing.T, bags []safeBag) []byte {
	t.Helper()
	safe := c0417Mustmarshal(t, c0417Mustmarshal(t, bags))
	authSafe := c0417Mustmarshal(t, []contentInfo{{ContentType: oidData, Content: c0417Explicit0(t, safe)}})
	return c0417Mustmarshal(t, pfxPDU{Version: 3, AuthSafe: contentInfo{ContentType: oidData, Content: c0417Explicit0(t, c0417Mustmarshal(t, authSafe))}})
}

func c0417CertBag(t *testing.T, der []byte, keyID string) safeBag {
	t.Helper()
	bag := safeBag{ID: oidCertBag, Value: c0417Explicit0(t, c0417Mustmarshal(t, certBag{ID: oidX509Certificate, Data: der}))}
	if keyID != "" {
		bag.Attributes = []pkcs12Attribute{{ID: oidLocalKeyID, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: c0417Mustmarshal(t, []byte(keyID))}}}
	}
	return bag
}

func c0417KeyBag(t *testing.T, keyID string) safeBag {
	t.Helper()
	return safeBag{ID: oidKeyBag, Value: c0417Explicit0(t, c0417Mustmarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true})),
		Attributes: []pkcs12Attribute{{ID: oidLocalKeyID, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: c0417Mustmarshal(t, []byte(keyID))}}}}
}

func c0417Cert(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, der
}

// C0417: a file that lists more bags than a keystore can sensibly hold is
// refused rather than walked.
func TestC0417TooManyBagsAreRefused(t *testing.T) {
	_, _, der := c0417Cert(t, "x", nil, nil)
	var certs []safeBag
	for i := 0; i <= maxBagsPerKind; i++ {
		certs = append(certs, c0417CertBag(t, der, ""))
	}
	if _, _, err := KeyEntries(c0417File(t, certs), ""); !errors.Is(err, errNotCertificateOnly) {
		t.Errorf("%d certificate bags: %v", len(certs), err)
	}
	var keys []safeBag
	for i := 0; i <= maxBagsPerKind; i++ {
		keys = append(keys, c0417KeyBag(t, "k"))
	}
	if _, _, err := KeyEntries(c0417File(t, keys), ""); !errors.Is(err, errNotCertificateOnly) {
		t.Errorf("%d key bags: %v", len(keys), err)
	}
}

// C0417: many key bags naming one certificate cost one chain build, not one
// each, so every bag still gets its chain within the signature-check budget
// even when the issuer name matches many candidates.
func TestC0417ChainIsBuiltOncePerLeaf(t *testing.T) {
	var bags []safeBag
	var issuer *x509.Certificate
	var issuerKey *ecdsa.PrivateKey
	for i := 0; i < 60; i++ { // 60 certificates named "CA"; the last one signed the leaf
		cert, key, der := c0417Cert(t, "CA", nil, nil)
		bags = append(bags, c0417CertBag(t, der, ""))
		issuer, issuerKey = cert, key
	}
	_, _, leafDER := c0417Cert(t, "leaf", issuer, issuerKey)
	bags = append(bags, c0417CertBag(t, leafDER, "k"))
	for i := 0; i < 200; i++ {
		bags = append(bags, c0417KeyBag(t, "k"))
	}
	keys, _, err := KeyEntries(c0417File(t, bags), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 200 {
		t.Fatalf("keys = %d", len(keys))
	}
	for i, k := range keys {
		if len(k.ChainDER) != 2 {
			t.Fatalf("key %d chain has %d certificates; the signature-check budget ran out", i, len(k.ChainDER))
		}
	}
}

// C0417: chain building stops spending signature checks when the budget ends.
func TestC0417SignatureBudgetStopsChainBuilding(t *testing.T) {
	var parsed []*x509.Certificate
	var certs []bagCertificate
	var issuer *x509.Certificate
	var issuerKey *ecdsa.PrivateKey
	for i := 0; i < 10; i++ {
		cert, key, der := c0417Cert(t, "CA", nil, nil)
		parsed = append(parsed, cert)
		certs = append(certs, bagCertificate{der: der})
		issuer, issuerKey = cert, key
	}
	leaf, _, der := c0417Cert(t, "leaf", issuer, issuerKey)
	parsed = append(parsed, leaf)
	certs = append(certs, bagCertificate{der: der})
	bySubject := map[string][]int{}
	for i, c := range parsed {
		bySubject[string(c.RawSubject)] = append(bySubject[string(c.RawSubject)], i)
	}
	budget := 3
	if chain := chainFrom(10, parsed, certs, bySubject, &budget); len(chain) != 1 || budget != 0 {
		t.Fatalf("chain %v budget %d; want the leaf alone once the budget is spent", chain, budget)
	}
	budget = 100
	if chain := chainFrom(10, parsed, certs, bySubject, &budget); len(chain) != 2 {
		t.Fatalf("chain %v with budget; want leaf and issuer", chain)
	}
}
