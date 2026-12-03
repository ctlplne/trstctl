// SPDX-License-Identifier: BUSL-1.1

package weakkey

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
)

// M0038: an oversized modulus is refused before the structural tests run.
// The modulus is even, so without the cap the small-factor test would fire
// instead; the cap must be the only finding.
func TestM0038OversizedRSAModulusIsRefusedBeforeStructuralChecks(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), MaxRSAModulusBits+64)
	n.Add(n, big.NewInt(1)).Lsh(n, 1) // even
	type pkcs1 struct {
		N *big.Int
		E int
	}
	inner, err := asn1.Marshal(pkcs1{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	spki, err := asn1.Marshal(struct {
		Algo struct {
			OID  asn1.ObjectIdentifier
			Null asn1.RawValue
		}
		Key asn1.BitString
	}{
		Algo: struct {
			OID  asn1.ObjectIdentifier
			Null asn1.RawValue
		}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, asn1.NullRawValue},
		Key: asn1.BitString{Bytes: inner, BitLength: len(inner) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, perr := x509.ParsePKIXPublicKey(spki); perr != nil {
		t.Skipf("the standard library already refuses this size at parse: %v", perr)
	}
	got, err := Default().CheckSPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Check != CheckKeySize {
		t.Fatalf("findings = %+v, want exactly one key_size finding", got)
	}
}
