// SPDX-License-Identifier: BUSL-1.1

package witness

import (
	"testing"

	"trstctl.com/trstctl/internal/reconcile/canon"
	"trstctl.com/trstctl/internal/reconcile/digest"
)

func n0236Leaves(t *testing.T, keys ...string) *digest.Tree {
	t.Helper()
	var leaves []digest.Leaf
	for _, k := range keys {
		rec := []byte("record-" + k)
		leaves = append(leaves, digest.Leaf{RecordKeyBytes: []byte(k), CanonicalRecordBytes: rec, Hash: digest.LeafHash([]byte(k), rec)})
	}
	tree, err := digest.BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// N0236: witness brackets must be adjacent (or at the first or last position).
func TestN0236WitnessAbsenceRequiresAdjacentBrackets(t *testing.T) {
	tree := n0236Leaves(t, "a", "b", "c", "d", "e")
	count := uint64(len(tree.Leaves))
	honest, ok := tree.AbsenceProof([]byte("bb"))
	if !ok {
		t.Fatal("no absence proof")
	}
	if !absenceFromDigest(honest).Verify(tree.Root, count) {
		t.Fatal("honest witness absence proof did not verify")
	}
	bracket := func(key string) *BracketProof {
		p, _ := tree.InclusionProof([]byte(key))
		return &BracketProof{
			RecordKeyBytes: p.RecordKeyBytes,
			RecordHash:     digest.RecordHash(p.CanonicalRecordBytes),
			Siblings:       proofNodes(p.Siblings),
		}
	}
	forged := &AbsenceProof{TargetKeyBytes: []byte("b"), Lower: bracket("a"), Upper: bracket("c")}
	if forged.Verify(tree.Root, count) {
		t.Fatal("non-adjacent brackets verified absence of a present key")
	}
	if (&AbsenceProof{TargetKeyBytes: []byte("z"), Lower: bracket("a")}).Verify(tree.Root, count) {
		t.Fatal("lone lower bracket that is not the last leaf verified")
	}
}

func n0236Key(id string) canon.RecordKey {
	return canon.RecordKey{TenantID: "t", RecordType: "secret", StableID: id}
}

func n0236Plane(t *testing.T, authority string, ids ...string) (digest.SignedDigest, *digest.Tree) {
	t.Helper()
	var leaves []digest.Leaf
	for _, id := range ids {
		k, err := digest.RecordKeyBytes(n0236Key(id))
		if err != nil {
			t.Fatal(err)
		}
		rec := []byte("rec-" + authority + "-" + id)
		leaves = append(leaves, digest.Leaf{RecordKeyBytes: k, CanonicalRecordBytes: rec, Hash: digest.LeafHash(k, rec)})
	}
	tree, err := digest.BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	return digest.SignedDigest{Body: digest.Body{AuthorityID: authority, MerkleRoot: tree.Root, RecordCount: uint64(len(ids))}}, tree
}

// N0236: entry claims are bound to the proofs that back them.
func TestN0236EntryClaimsBoundToProofs(t *testing.T) {
	dv, tv := n0236Plane(t, "vault", "a", "b", "c")
	dk, tk := n0236Plane(t, "kms", "a", "c")
	digests := map[string]digest.SignedDigest{"vault": dv, "kms": dk}
	keyB, _ := digest.RecordKeyBytes(n0236Key("b"))
	keyA, _ := digest.RecordKeyBytes(n0236Key("a"))
	incB, _ := tv.InclusionProof(keyB)
	incA, _ := tv.InclusionProof(keyA)
	absB, _ := tk.AbsenceProof(keyB)
	good := Entry{
		RecordKey: n0236Key("b"), Class: ClassPresence, PresentAuthority: "vault",
		Inclusions: []InclusionProofRef{{AuthorityID: "vault", Proof: inclusionFromDigest(incB)}},
		Absence:    absenceFromDigest(absB),
	}
	if err := verifyEntry(good, digests); err != nil {
		t.Fatalf("honest presence entry refused: %v", err)
	}
	// An inclusion of a different record than the entry names.
	wrong := good
	wrong.Inclusions = []InclusionProofRef{{AuthorityID: "vault", Proof: inclusionFromDigest(incA)}}
	if verifyEntry(wrong, digests) == nil {
		t.Fatal("presence entry accepted an inclusion for another record")
	}
	// No inclusion at all.
	none := good
	none.Inclusions = nil
	if verifyEntry(none, digests) == nil {
		t.Fatal("presence entry accepted without an inclusion")
	}
	// A disclosed record that is not what the inclusion commits to.
	lying := good
	lying.DisclosedRecords = []DisclosedRecord{{AuthorityID: "vault", RecordKey: n0236Key("b"), CanonicalRecordBytes: []byte("something else")}}
	if verifyEntry(lying, digests) == nil {
		t.Fatal("entry accepted a disclosed record its proof does not commit to")
	}
	// An attribute conflict backed by one authority twice, or identical bodies.
	incA2, _ := tk.InclusionProof(keyA)
	conflict := Entry{
		RecordKey: n0236Key("a"), Class: ClassAttributeConflict,
		Inclusions: []InclusionProofRef{
			{AuthorityID: "vault", Proof: inclusionFromDigest(incA)},
			{AuthorityID: "vault", Proof: inclusionFromDigest(incA)},
		},
	}
	if verifyEntry(conflict, digests) == nil {
		t.Fatal("attribute conflict accepted with one authority")
	}
	conflict.Inclusions[1] = InclusionProofRef{AuthorityID: "kms", Proof: inclusionFromDigest(incA2)}
	if err := verifyEntry(conflict, digests); err != nil {
		t.Fatalf("honest attribute conflict refused: %v", err)
	}
}

// N0236, N0050: a bracket's key is part of the leaf the verifier recomputes, so
// a bracket cannot carry a real leaf under another key, and a node hash cannot
// stand in for a leaf.
func TestN0236WitnessBracketKeyIsBoundToItsLeaf(t *testing.T) {
	tree := n0236Leaves(t, "a", "c", "e")
	count := uint64(len(tree.Leaves))
	honest, ok := tree.AbsenceProof([]byte("d"))
	if !ok {
		t.Fatal("no absence proof")
	}
	proof := absenceFromDigest(honest)
	if !proof.Verify(tree.Root, count) {
		t.Fatal("honest absence proof did not verify")
	}
	// "c" is present. Relabel the adjacent brackets c and e as b and e so that
	// c appears to fall between them.
	relabeled := absenceFromDigest(honest)
	relabeled.TargetKeyBytes = []byte("c")
	relabeled.Lower.RecordKeyBytes = []byte("b")
	if relabeled.Verify(tree.Root, count) {
		t.Fatal("a bracket relabeled with another key verified")
	}
	// The root offered as a record hash, with no siblings, must not verify.
	single := n0236Leaves(t, "m")
	rootAsLeaf := &AbsenceProof{TargetKeyBytes: []byte("z"), Lower: &BracketProof{RecordKeyBytes: []byte("a"), RecordHash: single.Root}}
	if rootAsLeaf.Verify(single.Root, 1) {
		t.Fatal("the root offered as a bracket verified")
	}
	if (&BracketProof{RecordKeyBytes: []byte("a"), RecordHash: []byte("short")}).Verify(tree.Root) {
		t.Fatal("a bracket with a malformed record hash verified")
	}
}
