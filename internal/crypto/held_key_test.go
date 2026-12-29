// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type heldKeyFixture struct {
	name      string
	cert, pem []byte
}

func heldKeyFixtures(t *testing.T) []heldKeyFixture {
	t.Helper()
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	selfSigned := func(signer DigestSigner) []byte {
		t.Helper()
		ca, err := SelfSignedHierarchyCA(signer, HierarchyCAProfile{CommonName: "held key test", TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return ca.CertificateDER
	}
	var out []heldKeyFixture
	for _, algorithm := range []Algorithm{ECDSAP256, ECDSAP384, RSA2048} {
		der, err := GeneratePKCS8(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := LockedKeyFromPKCS8(der)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signer.Destroy)
		out = append(out, heldKeyFixture{string(algorithm), selfSigned(signer), block("PRIVATE KEY", der)})
	}
	edCert, edKey := ed25519Fixture(t)
	out = append(out, heldKeyFixture{"Ed25519", edCert, block("PRIVATE KEY", edKey)})
	public, private, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := public.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(&testMLDSASigner{pub: raw, priv: private})
	expanded, err := private.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	octets, err := asn1.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := PureX509Algorithm("ML-DSA-65")
	der, err := MarshalOpaquePKCS8(oid.String(), octets)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, heldKeyFixture{"ML-DSA-65", cert, block("PRIVATE KEY", der)})

	for _, algorithm := range CompositeAlgorithms() {
		private, public, err := GenerateCompositeKey(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := CompositeSubjectPublicKeyInfo(PublicKey{Algorithm: algorithm, DER: public})
		if err != nil {
			t.Fatal(err)
		}
		key, err := CompositePKCS8(algorithm, private)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, heldKeyFixture{string(algorithm), certificateOver(t, spki), block("PRIVATE KEY", key)})
	}
	return out
}

// certificateOver is a certificate for a subject key that crypto/x509 cannot write: one that
// it did write, with the other key in its place and signed again.
func certificateOver(t *testing.T, spki []byte) []byte {
	t.Helper()
	authority, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "held composite key"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, authority.Public(), authority)
	if err != nil {
		t.Fatal(err)
	}
	model, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	var tbs asn1.RawValue
	if _, err := asn1.Unmarshal(model.RawTBSCertificate, &tbs); err != nil {
		t.Fatal(err)
	}
	tbs.FullBytes, tbs.Bytes = nil, bytes.Replace(tbs.Bytes, model.RawSubjectPublicKeyInfo, spki, 1)
	body, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	signature, err := ecdsa.SignASN1(rand.Reader, authority, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: body}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// ed25519Fixture builds a key and certificate directly: trstctl makes no Ed25519
// certificate, and a scan can still find one.
func ed25519Fixture(t *testing.T) (cert, pkcs8 []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "held key test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	cert, err = x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err = x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pkcs8
}

// Each kind of key proves itself over one statement and no other, and no other key, even of
// the same kind, proves a certificate.
func TestHeldKeyProofIsTheCertificatesKeyOverOneStatement(t *testing.T) {
	fixtures, others := heldKeyFixtures(t), heldKeyFixtures(t)
	for i, f := range fixtures {
		statement := []byte("job 7, attempt 1")
		signature, err := SignHeldKeyProof(f.pem, f.cert, statement)
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if err := VerifyHeldKeyProof(f.cert, statement, signature); err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if err := VerifyHeldKeyProof(f.cert, []byte("job 8, attempt 1"), signature); err == nil {
			t.Fatalf("%s: a proof answered another statement", f.name)
		}
		if err := VerifyHeldKeyProof(others[i].cert, statement, signature); err == nil {
			t.Fatalf("%s: a proof answered another certificate", f.name)
		}
		if _, err := SignHeldKeyProof(others[i].pem, f.cert, statement); !errors.Is(err, ErrHeldKeyProof) {
			t.Fatalf("%s: another key of the same kind gave %v", f.name, err)
		}
		// The certificate beside the key, as in one file for a proxy, is no hindrance.
		bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.cert}), f.pem...)
		if _, err := SignHeldKeyProof(bundle, f.cert, statement); err != nil {
			t.Fatalf("%s bundle: %v", f.name, err)
		}
		if _, err := SignHeldKeyProof(append(bundle, others[i].pem...), f.cert, statement); !errors.Is(err, ErrHeldKeyFile) {
			t.Fatalf("%s: two keys in one file gave %v", f.name, err)
		}
	}
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("sealed")})
	if _, err := SignHeldKeyProof(encrypted, fixtures[0].cert, []byte("s")); !errors.Is(err, ErrHeldKeyEncrypted) {
		t.Fatalf("an encrypted key file gave %v", err)
	}
}

// A certificate that only says it comes from an authority is told apart from one it signed.
func TestStandingUnderTellsAForgedIssuerName(t *testing.T) {
	signer := func() *LockedSigner {
		t.Helper()
		s, err := GenerateLockedKey(ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Destroy)
		return s
	}
	root := func(s DigestSigner, name string) []byte {
		t.Helper()
		ca, err := SelfSignedHierarchyCA(s, HierarchyCAProfile{CommonName: name, MaxPathLen: 1, TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return ca.CertificateDER
	}
	parentKey := signer()
	parent := root(parentKey, "old root")
	child, err := SignIntermediateHierarchyCA(parent, parentKey, signer().Public(), HierarchyCAProfile{CommonName: "leaf", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	namesake := root(signer(), "old root")
	if got := StandingUnder(child.CertificateDER, [][]byte{namesake, parent}); got != IssuerSigned {
		t.Fatalf("signed certificate = %v", got)
	}
	if got := StandingUnder(child.CertificateDER, [][]byte{namesake}); got != IssuerUnknown {
		t.Fatalf("another authority of the same name = %v", got)
	}
	if got := StandingUnder(child.CertificateDER, [][]byte{root(signer(), "new root")}); got != IssuerUnknown {
		t.Fatalf("no authority of that name = %v", got)
	}

	// Anybody can write the authority's name and key identifier into a certificate, but
	// not its signature.
	claimed, err := x509.ParseCertificate(parent)
	if err != nil {
		t.Fatal(err)
	}
	claimed.PublicKey = nil
	forger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)},
		claimed, forger.Public(), forger)
	if err != nil {
		t.Fatal(err)
	}
	if got := StandingUnder(forged, [][]byte{namesake, parent}); got != IssuerForged {
		t.Fatalf("a certificate with the authority's name and another signature = %v", got)
	}
}
