// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type crlTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCRLTestCA(t *testing.T, name string) crlTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return crlTestCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca crlTestCA) crl(t *testing.T, thisUpdate, nextUpdate time.Time, serials ...int64) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: thisUpdate, ReasonCode: 1})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyCRLEvidenceAcceptsAnExpiredCRLAsEvidence(t *testing.T) {
	ca := newCRLTestCA(t, "Issuing")
	now := time.Now()
	der := ca.crl(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), 0x1234, 0xabcd)
	for name, data := range map[string][]byte{"der": der, "pem": pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})} {
		evidence, err := VerifyCRLEvidence(data, ca.pem, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !evidence.Expired || len(evidence.Revoked) != 2 || evidence.Revoked[0].Serial != "1234" || evidence.Revoked[0].Reason != 1 {
			t.Fatalf("%s: evidence = %+v", name, evidence)
		}
	}
}

func TestVerifyCRLEvidenceTellsAnotherCAFromABadSignature(t *testing.T) {
	ca, other := newCRLTestCA(t, "Issuing"), newCRLTestCA(t, "Other")
	now := time.Now()
	if _, err := VerifyCRLEvidence(other.crl(t, now, now.Add(time.Hour), 5), ca.pem, now); !errors.Is(err, ErrCRLOtherCA) {
		t.Fatalf("a CRL of another CA: %v", err)
	}
	// Same name, different key: the CRL names this CA but another key signed it.
	impostor := newCRLTestCA(t, "Issuing")
	if _, err := VerifyCRLEvidence(impostor.crl(t, now, now.Add(time.Hour), 5), ca.pem, now); !errors.Is(err, ErrCRLBadSignature) {
		t.Fatalf("a CRL with a bad signature: %v", err)
	}
	if _, err := VerifyCRLEvidence([]byte("not a crl"), ca.pem, now); err == nil {
		t.Fatal("garbage was accepted as a CRL")
	}
}
