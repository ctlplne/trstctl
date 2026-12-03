// SPDX-License-Identifier: BUSL-1.1

package weakkey

import (
	"context"
	"math/big"
	"testing"
)

// C0511: a reported key whose modulus is a multiple of a victim's modulus
// shares no prime with it that the victim's holder did not already publish.
// The victim is not flagged; a genuine shared prime in the same set still is.
func TestC0511MultipleOfAModulusIsNotASharedPrime(t *testing.T) {
	p, q, s1, s2, s3 := prime(t, 512), prime(t, 512), prime(t, 512), prime(t, 512), prime(t, 512)
	victim := new(big.Int).Mul(p, q)
	planted := new(big.Int).Mul(victim, big.NewInt(3))
	weakA := new(big.Int).Mul(s1, s2)
	weakB := new(big.Int).Mul(s1, s3)
	rep, err := SharedFactors(context.Background(), [][]byte{
		rsaSPKI(t, victim, 65537), rsaSPKI(t, planted, 65537), rsaSPKI(t, weakA, 65537), rsaSPKI(t, weakB, 65537)})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int][]int{}
	for _, s := range rep.Shared {
		got[s.Index] = s.Partners
	}
	if _, flagged := got[0]; flagged {
		t.Fatalf("the victim was flagged because another key is a multiple of it: %+v", rep.Shared)
	}
	if _, flagged := got[1]; flagged {
		t.Fatalf("the multiple was reported as sharing a prime: %+v", rep.Shared)
	}
	if len(got[2]) != 1 || got[2][0] != 3 || len(got[3]) != 1 || got[3][0] != 2 {
		t.Fatalf("the genuine shared prime was lost: %+v", rep.Shared)
	}
}
