// SPDX-License-Identifier: BUSL-1.1

package dbtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/trust"
)

// C0415: Mongo's status-endpoint bound must run after, not instead of, the
// distrust check that VerifiedClientTLSConfig installs.
func TestC0415MongoKeepsTheDistrustCheck(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c0415 root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cfg, err := Mongo("db.example.test", caPEM)
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	if err := cfg.VerifyConnection(state); err != nil {
		t.Fatalf("clean chain refused: %v", err)
	}
	body, _ := json.Marshal(map[string]any{"schema": 1, "updated": "2026-12-01", "entries": []trust.Entry{{
		Name: "C0415 distrusted root", Kind: trust.KindRoot, SPKISHA256: trust.SPKISHA256(cert),
		Reason: "test", Sources: []string{"test"}, Since: "2026-12-01"}}})
	list, err := trust.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.SetOperator(list); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trust.SetOperator(nil) })
	err = cfg.VerifyConnection(state)
	if err == nil || !strings.Contains(err.Error(), "distrusted") {
		t.Fatalf("a chain under a distrusted root was accepted through dbtls.Mongo: %v", err)
	}
}
