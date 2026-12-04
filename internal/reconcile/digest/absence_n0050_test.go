// SPDX-License-Identifier: BUSL-1.1

package digest

import "testing"

// TestN0050AbsenceProofComparedKeyMustBeTheIncludedKey pins that a bracketing
// leaf cannot carry a free key: the key compared with the target has to be the
// one its inclusion proof commits to.
func TestN0050AbsenceProofComparedKeyMustBeTheIncludedKey(t *testing.T) {
	var leaves []Leaf
	for _, k := range []string{"a", "c", "e"} {
		rec := []byte("record-" + k)
		leaves = append(leaves, Leaf{RecordKeyBytes: []byte(k), CanonicalRecordBytes: rec, Hash: LeafHash([]byte(k), rec)})
	}
	tree, err := BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	honest, ok := tree.AbsenceProof([]byte("b"))
	if !ok || !honest.VerifyAbsence(tree.Root, uint64(len(tree.Leaves))) {
		t.Fatal("an honest absence proof for b did not verify")
	}
	// "c" is present. Present a real inclusion proof for "a" under the free
	// key "b" so the order check b < c < e passes.
	forged := AbsenceProof{TargetKeyBytes: []byte("c"), Lower: tree.proofLeaf(0), Upper: tree.proofLeaf(2)}
	forged.Lower.RecordKeyBytes = []byte("b")
	if forged.VerifyAbsence(tree.Root, uint64(len(tree.Leaves))) {
		t.Fatal("a forged absence proof for a present key verified")
	}
}
