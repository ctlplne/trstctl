// SPDX-License-Identifier: BUSL-1.1

package witness

import (
	"bytes"

	"trstctl.com/trstctl/internal/reconcile/digest"
)

type ProofNode struct {
	Hash []byte `json:"hash"`
	Left bool   `json:"left,omitempty"`
}

type InclusionProof struct {
	RecordKeyBytes       []byte      `json:"record_key_bytes"`
	CanonicalRecordBytes []byte      `json:"canonical_record_bytes"`
	Siblings             []ProofNode `json:"siblings,omitempty"`
}

// BracketProof is one bracketing leaf of an absence proof. It carries the
// neighbor record's hash, not its body, so the neighbor stays undisclosed. The
// verifier recomputes the leaf from the key and the record hash, so the key
// shown is the key the signed tree holds at that position (N0236, N0050).
type BracketProof struct {
	RecordKeyBytes []byte      `json:"record_key_bytes"`
	RecordHash     []byte      `json:"record_hash"`
	Siblings       []ProofNode `json:"siblings,omitempty"`
}

type AbsenceProof struct {
	TargetKeyBytes []byte        `json:"target_key_bytes"`
	Lower          *BracketProof `json:"lower,omitempty"`
	Upper          *BracketProof `json:"upper,omitempty"`
}

func (p InclusionProof) Verify(root []byte) bool {
	return digest.InclusionProof{
		RecordKeyBytes:       append([]byte(nil), p.RecordKeyBytes...),
		CanonicalRecordBytes: append([]byte(nil), p.CanonicalRecordBytes...),
		Siblings:             digestNodes(p.Siblings),
	}.VerifyInclusion(root)
}

func (p BracketProof) Verify(root []byte) bool {
	if len(p.RecordKeyBytes) == 0 {
		return false
	}
	cur := digest.LeafHashFromRecordHash(p.RecordKeyBytes, p.RecordHash)
	if cur == nil {
		return false
	}
	for _, sib := range p.Siblings {
		if len(sib.Hash) != 32 {
			return false
		}
		if sib.Left {
			cur = digest.NodeHash(sib.Hash, cur)
		} else {
			cur = digest.NodeHash(cur, sib.Hash)
		}
	}
	return bytes.Equal(cur, root)
}

// index derives the bracket's leaf position in a tree of recordCount leaves.
func (p BracketProof) index(recordCount uint64) (uint64, bool) {
	return digest.InclusionProof{Siblings: digestNodes(p.Siblings)}.LeafIndex(recordCount)
}

// Verify checks the absence proof against root for a tree of recordCount
// leaves (the signed digest's RecordCount). The brackets must be adjacent, a
// lone lower bracket must be the last leaf and a lone upper the first (N0236).
func (p AbsenceProof) Verify(root []byte, recordCount uint64) bool {
	if len(p.TargetKeyBytes) == 0 {
		return false
	}
	if p.Lower == nil && p.Upper == nil {
		return recordCount == 0 && bytes.Equal(root, digest.EmptyRoot())
	}
	if recordCount == 0 {
		return false
	}
	var lowerIdx, upperIdx uint64
	var ok bool
	if p.Lower != nil {
		if bytes.Compare(p.Lower.RecordKeyBytes, p.TargetKeyBytes) >= 0 || !p.Lower.Verify(root) {
			return false
		}
		if lowerIdx, ok = p.Lower.index(recordCount); !ok {
			return false
		}
	}
	if p.Upper != nil {
		if bytes.Compare(p.TargetKeyBytes, p.Upper.RecordKeyBytes) >= 0 || !p.Upper.Verify(root) {
			return false
		}
		if upperIdx, ok = p.Upper.index(recordCount); !ok {
			return false
		}
	}
	switch {
	case p.Lower != nil && p.Upper != nil:
		return bytes.Compare(p.Lower.RecordKeyBytes, p.Upper.RecordKeyBytes) < 0 && upperIdx == lowerIdx+1
	case p.Lower != nil:
		return lowerIdx == recordCount-1
	default:
		return upperIdx == 0
	}
}

func inclusionFromDigest(p digest.InclusionProof) InclusionProof {
	return InclusionProof{
		RecordKeyBytes:       append([]byte(nil), p.RecordKeyBytes...),
		CanonicalRecordBytes: append([]byte(nil), p.CanonicalRecordBytes...),
		Siblings:             proofNodes(p.Siblings),
	}
}

func absenceFromDigest(p digest.AbsenceProof) *AbsenceProof {
	out := &AbsenceProof{TargetKeyBytes: append([]byte(nil), p.TargetKeyBytes...)}
	if p.Lower != nil {
		out.Lower = bracketFromDigest(*p.Lower)
	}
	if p.Upper != nil {
		out.Upper = bracketFromDigest(*p.Upper)
	}
	return out
}

func bracketFromDigest(p digest.ProofLeaf) *BracketProof {
	return &BracketProof{
		RecordKeyBytes: append([]byte(nil), p.RecordKeyBytes...),
		RecordHash:     digest.RecordHash(p.CanonicalRecordBytes),
		Siblings:       proofNodes(p.Proof.Siblings),
	}
}

func proofNodes(in []digest.ProofNode) []ProofNode {
	out := make([]ProofNode, len(in))
	for i, n := range in {
		out[i] = ProofNode{Hash: append([]byte(nil), n.Hash...), Left: n.Left}
	}
	return out
}

func digestNodes(in []ProofNode) []digest.ProofNode {
	out := make([]digest.ProofNode, len(in))
	for i, n := range in {
		out[i] = digest.ProofNode{Hash: append([]byte(nil), n.Hash...), Left: n.Left}
	}
	return out
}
