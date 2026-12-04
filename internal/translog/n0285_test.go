// SPDX-License-Identifier: BUSL-1.1

package translog

import (
	"bytes"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestN0285AppendLeafMatchesAppendWithoutHeadWork(t *testing.T) {
	a, b := New(nil), New(nil)
	var last STH
	for i := 0; i < 50; i++ {
		entry := []byte{byte(i), 7}
		var err error
		if _, last, err = a.Append(entry); err != nil {
			t.Fatal(err)
		}
		if idx := b.AppendLeaf(entry); idx != i {
			t.Fatalf("index = %d, want %d", idx, i)
		}
	}
	head, err := b.Head()
	if err != nil {
		t.Fatal(err)
	}
	if head.TreeSize != last.TreeSize || !bytes.Equal(head.RootHash, last.RootHash) {
		t.Fatal("AppendLeaf produced a different tree")
	}
}

type countingSigner struct {
	crypto.Signer
	n int
}

func (c *countingSigner) Sign(m []byte, o crypto.SignOptions) ([]byte, error) {
	c.n++
	return c.Signer.Sign(m, o)
}

// TestN0285SignedRebuildSignsOnce proves a signed rebuild that appends leaves with
// AppendLeaf and then proves an index costs one signature, not one per leaf, which is
// what the succession proof rebuilds rely on.
func TestN0285SignedRebuildSignsOnce(t *testing.T) {
	cs := &countingSigner{Signer: newSigner(t)}
	log := New(cs)
	for i := 0; i < 40; i++ {
		log.AppendLeaf([]byte{byte(i)})
	}
	if _, err := log.Prove(7); err != nil {
		t.Fatal(err)
	}
	if cs.n != 1 {
		t.Fatalf("signatures = %d, want 1", cs.n)
	}
}
