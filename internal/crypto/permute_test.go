// SPDX-License-Identifier: BUSL-1.1

package crypto

import "testing"

func TestPermute52IsAKeyedReversibleScrambling(t *testing.T) {
	key, other := []byte("key-one-for-the-permutation-test"), []byte("key-two-for-the-permutation-test")
	seen := map[uint64]uint64{}
	for _, n := range []uint64{0, 1, 2, 3, 1000, 1001, 1 << 26, 1<<52 - 1} {
		masked, ok := Permute52(key, []byte("tenant-a"), n, false)
		if !ok || masked >= 1<<52 {
			t.Fatalf("mask(%d) = %d %v", n, masked, ok)
		}
		if back, ok := Permute52(key, []byte("tenant-a"), masked, true); !ok || back != n {
			t.Fatalf("unmask(mask(%d)) = %d %v", n, back, ok)
		}
		if prior, dup := seen[masked]; dup {
			t.Fatalf("%d and %d map to the same value", prior, n)
		}
		seen[masked] = n
		if otherTenant, _ := Permute52(key, []byte("tenant-b"), n, false); otherTenant == masked {
			t.Fatalf("two tweaks agree on %d", n)
		}
		if otherKey, _ := Permute52(other, []byte("tenant-a"), n, false); otherKey == masked {
			t.Fatalf("two keys agree on %d", n)
		}
	}
	// Neighbors do not stay neighbors: the difference of two outputs says
	// nothing about the difference of the inputs.
	a, _ := Permute52(key, []byte("tenant-a"), 1000, false)
	b, _ := Permute52(key, []byte("tenant-a"), 1001, false)
	if a == b+1 || b == a+1 {
		t.Fatalf("neighbors stayed neighbors: %d %d", a, b)
	}
	if _, ok := Permute52(key, nil, 1<<52, false); ok {
		t.Fatal("a number out of range was accepted")
	}
	if _, ok := Permute52(nil, nil, 1, false); ok {
		t.Fatal("an empty key was accepted")
	}
}
