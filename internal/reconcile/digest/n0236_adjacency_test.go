// SPDX-License-Identifier: BUSL-1.1

package digest

import (
	"fmt"
	"testing"
)

func n0236Tree(t *testing.T, n int) *Tree {
	t.Helper()
	var leaves []Leaf
	for i := 0; i < n; i++ {
		k := []byte(fmt.Sprintf("k%02d", i*2))
		rec := []byte("record-" + string(k))
		leaves = append(leaves, Leaf{RecordKeyBytes: k, CanonicalRecordBytes: rec, Hash: LeafHash(k, rec)})
	}
	tree, err := BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// N0236: absence needs adjacent bracketing leaves, so two real but
// non-adjacent leaves cannot prove a present key absent.
func TestN0236AbsenceRequiresAdjacentBrackets(t *testing.T) {
	for n := 1; n <= 11; n++ {
		tree := n0236Tree(t, n)
		count := uint64(n)
		for i := range tree.Leaves {
			proof, _ := tree.InclusionProof(tree.Leaves[i].RecordKeyBytes)
			if got, ok := proof.LeafIndex(count); !ok || got != uint64(i) {
				t.Fatalf("n=%d leaf %d index = %d, %v", n, i, got, ok)
			}
		}
		// Honest absence proofs at every gap, and before/after the extremes.
		for i := 0; i <= n; i++ {
			target := []byte(fmt.Sprintf("k%02d", i*2-1))
			abs, ok := tree.AbsenceProof(target)
			if !ok || !abs.VerifyAbsence(tree.Root, count) {
				t.Fatalf("n=%d honest absence at gap %d did not verify", n, i)
			}
		}
		if n < 3 {
			continue
		}
		// Present key k02 bracketed by the real leaves k00 and k04 (indexes 0 and 2).
		forged := AbsenceProof{TargetKeyBytes: []byte("k02"), Lower: tree.proofLeaf(0), Upper: tree.proofLeaf(2)}
		if forged.VerifyAbsence(tree.Root, count) {
			t.Fatalf("n=%d: non-adjacent brackets proved a present key absent", n)
		}
		// A lone lower bracket that is not the last leaf, and a lone upper that is not the first.
		if (AbsenceProof{TargetKeyBytes: []byte("k99"), Lower: tree.proofLeaf(0)}).VerifyAbsence(tree.Root, count) {
			t.Fatalf("n=%d: lone lower bracket that is not the last leaf verified", n)
		}
		if (AbsenceProof{TargetKeyBytes: []byte("a"), Upper: tree.proofLeaf(n - 1)}).VerifyAbsence(tree.Root, count) {
			t.Fatalf("n=%d: lone upper bracket that is not the first leaf verified", n)
		}
	}
}
