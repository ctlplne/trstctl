// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type compositeVectorFile struct {
	M     string `json:"m"`
	Ctx   string `json:"ctx"`
	Tests []struct {
		TcID         string `json:"tcId"`
		PK           string `json:"pk"`
		X5C          string `json:"x5c"`
		SK           string `json:"sk"`
		SKPKCS8      string `json:"sk_pkcs8"`
		S            string `json:"s"`
		SWithContext string `json:"sWithContext"`
	} `json:"tests"`
}

func compositeB64(t *testing.T, s string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCompositeRFC10073Vectors checks every implemented composite algorithm
// against the RFC's own vectors: the published signatures verify (with and
// without a context), the published private key gives the published public key
// and PKCS#8, the published self-signed certificate verifies, and a signature
// made here verifies under the published public key.
func TestCompositeRFC10073Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/composite_mldsa_rfc10073.json")
	if err != nil {
		t.Fatal(err)
	}
	var file compositeVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	message, ctx := compositeB64(t, file.M), compositeB64(t, file.Ctx)
	seen := map[Algorithm]bool{}
	for _, tc := range file.Tests {
		algorithm := Algorithm(strings.TrimPrefix(tc.TcID, "id-"))
		t.Run(string(algorithm), func(t *testing.T) {
			if !IsComposite(algorithm) {
				t.Fatalf("%s is not implemented", algorithm)
			}
			seen[algorithm] = true
			pub := PublicKey{Algorithm: algorithm, DER: compositeB64(t, tc.PK)}
			private := compositeB64(t, tc.SK)
			if err := CheckCompositePublicKey(pub); err != nil {
				t.Fatal(err)
			}
			if err := CompositeVerify(pub, message, nil, compositeB64(t, tc.S)); err != nil {
				t.Fatalf("published signature: %v", err)
			}
			if err := CompositeVerify(pub, message, ctx, compositeB64(t, tc.SWithContext)); err != nil {
				t.Fatalf("published signature with context: %v", err)
			}
			if CompositeVerify(pub, message, ctx, compositeB64(t, tc.S)) == nil {
				t.Fatal("a signature without context verified under a context")
			}
			derived, err := CompositePublicFromPrivate(algorithm, private)
			if err != nil || !bytes.Equal(derived, pub.DER) {
				t.Fatalf("public key from the published private key: equal=%v err=%v", bytes.Equal(derived, pub.DER), err)
			}
			pkcs8, err := CompositePKCS8(algorithm, private)
			if err != nil || !bytes.Equal(pkcs8, compositeB64(t, tc.SKPKCS8)) {
				t.Fatalf("PKCS#8 differs from the published one: %v", err)
			}
			signature, err := CompositeSign(algorithm, private, message, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := CompositeVerify(pub, message, ctx, signature); err != nil {
				t.Fatalf("own signature: %v", err)
			}

			// The published certificate: its SubjectPublicKeyInfo is ours, and
			// its self-signature verifies over the raw TBS.
			cert, err := x509.ParseCertificate(compositeB64(t, tc.X5C))
			if err != nil {
				t.Fatal(err)
			}
			spki, err := CompositeSubjectPublicKeyInfo(pub)
			if err != nil || !bytes.Equal(spki, cert.RawSubjectPublicKeyInfo) {
				t.Fatalf("SubjectPublicKeyInfo differs from the published certificate: %v", err)
			}
			if err := CompositeVerify(pub, cert.RawTBSCertificate, nil, cert.Signature); err != nil {
				t.Fatalf("published certificate self-signature: %v", err)
			}
			oid, _ := CompositeX509OID(algorithm)
			var outer struct {
				TBS       asn1.RawValue
				Algorithm struct {
					OID        asn1.ObjectIdentifier
					Parameters asn1.RawValue `asn1:"optional"`
				}
				Signature asn1.BitString
			}
			if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil || outer.Algorithm.OID.String() != oid || len(outer.Algorithm.Parameters.FullBytes) != 0 {
				t.Fatalf("certificate signature algorithm = %v params=%d err=%v, want %s with none", outer.Algorithm.OID, len(outer.Algorithm.Parameters.FullBytes), err, oid)
			}
		})
	}
	for _, algorithm := range CompositeAlgorithms() {
		if !seen[algorithm] {
			t.Errorf("%s has no RFC vector in the fixture", algorithm)
		}
	}
}

// TestCompositeNeedsBothParts proves a composite signature fails when either
// part is wrong, and that a fresh key signs and verifies.
func TestCompositeNeedsBothParts(t *testing.T) {
	for _, algorithm := range CompositeAlgorithms() {
		t.Run(string(algorithm), func(t *testing.T) {
			private, public, err := GenerateCompositeKey(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			pub := PublicKey{Algorithm: algorithm, DER: public}
			message := []byte("to be signed")
			signature, err := CompositeSign(algorithm, private, message, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := CompositeVerify(pub, message, nil, signature); err != nil {
				t.Fatal(err)
			}
			p, _ := compositeFor(algorithm)
			// Break the ML-DSA part only.
			broken := append([]byte(nil), signature...)
			broken[10] ^= 0x01
			if CompositeVerify(pub, message, nil, broken) == nil {
				t.Fatal("verified with a broken ML-DSA part")
			}
			// Replace the traditional part with one made by another key.
			otherPrivate, _, err := GenerateCompositeKey(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			otherSignature, err := CompositeSign(algorithm, otherPrivate, message, nil)
			if err != nil {
				t.Fatal(err)
			}
			mixed := append(append([]byte(nil), signature[:p.mldsaSig]...), otherSignature[p.mldsaSig:]...)
			if CompositeVerify(pub, message, nil, mixed) == nil {
				t.Fatal("verified with another key's traditional part")
			}
			// And the reverse: another key's ML-DSA part.
			mixed = append(append([]byte(nil), otherSignature[:p.mldsaSig]...), signature[p.mldsaSig:]...)
			if CompositeVerify(pub, message, nil, mixed) == nil {
				t.Fatal("verified with another key's ML-DSA part")
			}
			if CompositeVerify(pub, []byte("another message"), nil, signature) == nil {
				t.Fatal("verified another message")
			}
			if CompositeVerify(pub, message, nil, append(append([]byte(nil), signature...), 0)) == nil {
				t.Fatal("verified with trailing bytes")
			}
			if _, err := CompositeSign(algorithm, private, message, make([]byte, 256)); err == nil {
				t.Fatal("signed with a context longer than 255 bytes")
			}
		})
	}
}

// A FIPS build refuses composite keys: the ML-DSA part runs outside the module.
func TestCompositeIsRefusedWhileTheFIPSModuleIsActive(t *testing.T) {
	private, public, err := GenerateCompositeKey(CompositeDefault)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := CompositeSign(CompositeDefault, private, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	pqcFIPSProbe = func() bool { return true }
	t.Cleanup(func() { pqcFIPSProbe = FIPSEnabled })
	if _, _, err := GenerateCompositeKey(CompositeDefault); err == nil {
		t.Fatal("generated under FIPS")
	}
	if _, err := CompositeSign(CompositeDefault, private, []byte("m"), nil); err == nil {
		t.Fatal("signed under FIPS")
	}
	if err := CompositeVerify(PublicKey{Algorithm: CompositeDefault, DER: public}, []byte("m"), nil, signature); err == nil {
		t.Fatal("verified under FIPS")
	}
}

// FuzzCompositeVerify feeds arbitrary keys and signatures to the verifier.
func FuzzCompositeVerify(f *testing.F) {
	private, public, err := GenerateCompositeKey(CompositeMLDSA44ECDSAP256)
	if err != nil {
		f.Fatal(err)
		return
	}
	signature, err := CompositeSign(CompositeMLDSA44ECDSAP256, private, []byte("seed"), nil)
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(uint8(1), public, []byte("seed"), signature)
	f.Add(uint8(0), []byte{4}, []byte{}, []byte{0x30})
	algorithms := CompositeAlgorithms()
	f.Fuzz(func(t *testing.T, pick uint8, pub, message, sig []byte) {
		algorithm := algorithms[int(pick)%len(algorithms)]
		key := PublicKey{Algorithm: algorithm, DER: pub}
		wellFormed := CheckCompositePublicKey(key) == nil
		// The seed key is made afresh in every process, and the fuzz engine
		// runs the target in worker processes, so "is this the seed key" cannot
		// be asked here. What must hold for any input: nothing panics, and a
		// signature never verifies under a key the key check refuses.
		if err := CompositeVerify(key, message, nil, sig); err == nil && !wellFormed {
			t.Fatalf("a signature verified under a key the key check refuses")
		}
	})
}
