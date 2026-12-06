// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// The fixture was made with OpenSSL 3.6.5: for each parameter set a throwaway
// key signed the 64-byte mu this package computed ("pkeyutl -sign -pkeyopt
// mu:1"). The signature verifies over the original message only if mu is the
// FIPS 204 message representative, so this pins MLDSAExternalMu to an
// independent implementation.
func TestMLDSAExternalMuMatchesAnIndependentSigner(t *testing.T) {
	raw, err := os.ReadFile("testdata/mldsa_external_mu_openssl.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Algorithm, SPKI, Message, Mu, Signature string }
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 3 {
		t.Fatalf("fixture: %d rows, err %v", len(rows), err)
	}
	decode := func(s string) []byte {
		t.Helper()
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, row := range rows {
		t.Run(row.Algorithm, func(t *testing.T) {
			pub, err := MLDSAPublicKeyFromSPKI(decode(row.SPKI), Algorithm(row.Algorithm))
			if err != nil {
				t.Fatal(err)
			}
			mu, err := MLDSAExternalMu(pub, []byte(row.Message))
			if err != nil {
				t.Fatal(err)
			}
			if len(mu) != MLDSAMuSize || !bytes.Equal(mu, decode(row.Mu)) {
				t.Fatal("mu differs from the one the fixture's signature was made over")
			}
			if err := VerifyPureSignature(pub, []byte(row.Message), decode(row.Signature)); err != nil {
				t.Fatalf("the signature over mu does not verify over the message: %v", err)
			}
			if err := VerifyPureSignature(pub, []byte(row.Message+"."), decode(row.Signature)); err == nil {
				t.Fatal("a different message verified")
			}
			// mu is bound to the key and the message.
			other, _ := MLDSAExternalMu(pub, []byte(row.Message+"."))
			if bytes.Equal(other, mu) {
				t.Fatal("mu does not depend on the message")
			}
			// A key of another parameter set is refused, as is a damaged one.
			wrong := Algorithm("ML-DSA-44")
			if row.Algorithm == "ML-DSA-44" {
				wrong = Algorithm("ML-DSA-65")
			}
			if _, err := MLDSAPublicKeyFromSPKI(decode(row.SPKI), wrong); err == nil {
				t.Fatal("a key of another parameter set was accepted")
			}
			spki := decode(row.SPKI)
			if _, err := MLDSAPublicKeyFromSPKI(spki[:len(spki)-1], Algorithm(row.Algorithm)); err == nil {
				t.Fatal("a truncated key was accepted")
			}
			if set, ok := MLDSAParameterSet(pub.Algorithm); !ok || fmt.Sprintf("ML-DSA-%d", set) != row.Algorithm {
				t.Fatalf("parameter set = %d", set)
			}
		})
	}
	if _, err := MLDSAExternalMu(PublicKey{Algorithm: ECDSAP256, DER: []byte{1}}, nil); err == nil {
		t.Fatal("mu for a classical key")
	}
}

func FuzzMLDSAPublicKeyFromSPKI(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte("not der"))
	f.Fuzz(func(t *testing.T, der []byte) {
		for _, alg := range []Algorithm{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
			if pub, err := MLDSAPublicKeyFromSPKI(der, alg); err == nil && pub.Algorithm != alg {
				t.Fatal("accepted a key of another algorithm")
			}
		}
	})
}
