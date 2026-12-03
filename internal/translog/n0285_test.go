// SPDX-License-Identifier: BUSL-1.1

package translog

import (
	"bytes"
	"testing"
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
