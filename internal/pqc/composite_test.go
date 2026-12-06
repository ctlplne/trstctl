// SPDX-License-Identifier: BUSL-1.1

package pqc

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// TestCompositeLeafIssuance takes each composite algorithm through the product
// path: the host makes the key and the request, the CA checks the proof of
// possession and issues, and the leaf carries the composite key unchanged.
func TestCompositeLeafIssuance(t *testing.T) {
	ca, err := boundarycrypto.GenerateLockedKey(boundarycrypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Destroy()
	caDER, err := boundarycrypto.SelfSignedCACert(ca, "composite CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := boundarycrypto.CertificateRequestTemplate{CommonName: "api.example.test", DNSNames: []string{"api.example.test"}}
	for _, algorithm := range boundarycrypto.CompositeAlgorithms() {
		t.Run(string(algorithm), func(t *testing.T) {
			key, err := GenerateHostMLDSASubjectKey(tmpl, algorithm)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			info, recognized, err := ParseOpaqueSubjectCSR(key.CSRDER)
			if err != nil || !recognized || info.KeyAlgorithm != string(algorithm) {
				t.Fatalf("parse: %+v recognized=%v err=%v", info, recognized, err)
			}
			leafDER, err := SignLicensedLeafFromCSRWithProfile(caDER, ca, key.CSRDER, time.Hour, boundarycrypto.LeafProfile{})
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			leaf, ok, err := InspectCompositeLeaf(leafDER)
			if err != nil || !ok || leaf.Algorithm != algorithm {
				t.Fatalf("leaf: %+v ok=%v err=%v", leaf, ok, err)
			}
			spki, err := boundarycrypto.CompositeSubjectPublicKeyInfo(boundarycrypto.PublicKey{Algorithm: algorithm, DER: leaf.PublicKey})
			if err != nil || !bytes.Equal(spki, key.PublicKeyDER) {
				t.Fatalf("the leaf's key is not the requested key: %v", err)
			}
			// Inventory labels the leaf with the composite algorithm's own name.
			inventory, err := certinfo.InspectDER(leafDER)
			if err != nil || inventory.KeyAlgorithm != string(algorithm) {
				t.Fatalf("inventory label = %q, err %v", inventory.KeyAlgorithm, err)
			}
			if class, ok := ClassifyAlgorithm(algorithm); !ok || !class.PostQuantum {
				t.Fatalf("classification = %+v ok=%v", class, ok)
			}
			// The exported private key is the RFC 10073 PKCS#8 of that key.
			exported, err := key.PrivateKeyPEM()
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(exported)
			if block == nil || block.Type != "PRIVATE KEY" {
				t.Fatal("exported key is not PKCS#8 PEM")
			}
		})
	}
}

// TestCompositeCSRNeedsBothProofs proves a request is refused unless its
// signature verifies under both parts of the key it names.
func TestCompositeCSRNeedsBothProofs(t *testing.T) {
	tmpl := boundarycrypto.CertificateRequestTemplate{CommonName: "api.example.test", DNSNames: []string{"api.example.test"}}
	signer, err := GenerateCompositeKey(DefaultHybrid)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := CreateCompositeCSR(tmpl, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, recognized, err := ParseCompositeCSR(csr); err != nil || !recognized {
		t.Fatalf("honest request: recognized=%v err=%v", recognized, err)
	}
	// Flip one bit near the end: inside the ECDSA part of the signature.
	tampered := append([]byte(nil), csr...)
	tampered[len(tampered)-3] ^= 0x01
	if _, recognized, err := ParseCompositeCSR(tampered); err == nil || !recognized {
		t.Fatalf("a request with a broken traditional proof was accepted (recognized=%v)", recognized)
	}
	// A request naming someone else's composite key, signed by ours.
	other, err := GenerateCompositeKey(DefaultHybrid)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	forged, err := boundarycrypto.CreateOpaqueCertificateRequest(tmpl, mustCompositeOID(t), &borrowedPublic{CompositeSigner: signer, public: other.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseCompositeCSR(forged); err == nil || !strings.Contains(err.Error(), "proof of possession") {
		t.Fatalf("a request for a key the requester does not hold: %v", err)
	}
	// A classical request is not claimed by this parser.
	classical, err := boundarycrypto.GenerateLockedKey(boundarycrypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer classical.Destroy()
	plain, err := boundarycrypto.CreateCertificateRequest(tmpl, classical)
	if err != nil {
		t.Fatal(err)
	}
	if _, recognized, err := ParseOpaqueSubjectCSR(plain); err != nil || recognized {
		t.Fatalf("classical request: recognized=%v err=%v", recognized, err)
	}
}

type borrowedPublic struct {
	*CompositeSigner
	public boundarycrypto.PublicKey
}

func (b *borrowedPublic) Public() boundarycrypto.PublicKey { return b.public }

func mustCompositeOID(t *testing.T) string {
	t.Helper()
	oid, ok := boundarycrypto.CompositeX509OID(DefaultHybrid)
	if !ok {
		t.Fatal("no OID for the default hybrid")
	}
	return oid
}

// TestCompositeSignerLifetime proves the key reloads from its sealed form and
// refuses every use after Destroy.
func TestCompositeSignerLifetime(t *testing.T) {
	signer, err := GenerateCompositeKey(CompositeMLDSA65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	private, err := signer.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewCompositeSignerFromPrivateKey(CompositeMLDSA65Ed25519, private)
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Destroy()
	if !bytes.Equal(reloaded.Public().DER, signer.Public().DER) {
		t.Fatal("a reloaded key has another public key")
	}
	signature, err := reloaded.Sign([]byte("message"), boundarycrypto.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyComposite(signer.Public(), []byte("message"), signature); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCompositeSignerFromPrivateKey(CompositeMLDSA65ECDSAP256, private); err == nil {
		t.Fatal("a key loaded under another composite algorithm")
	}
	signer.Destroy()
	if _, err := signer.Sign([]byte("message"), boundarycrypto.SignOptions{}); err == nil {
		t.Fatal("signed after Destroy")
	}
	if _, err := signer.PrivateKeyBytes(); err == nil {
		t.Fatal("exported after Destroy")
	}
	if _, err := signer.PKCS8(); err == nil {
		t.Fatal("exported PKCS#8 after Destroy")
	}
}
