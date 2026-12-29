// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"math"
	"testing"
)

func TestImportBodySpaceChecksBeforeAdding(t *testing.T) {
	for _, lengths := range [][3]int{
		{math.MaxInt, 1, 1},
		{1, math.MaxInt, 1},
		{1, 1, math.MaxInt},
		{1, math.MaxInt / 2, math.MaxInt / 2},
	} {
		if _, err := importBodySpace(lengths[0], lengths[1], lengths[2]); err == nil {
			t.Fatalf("accepted unrepresentable import lengths %v", lengths)
		}
	}
	const file, passphrase = 32 << 10, 32
	space, err := importBodySpace(8192, file, passphrase)
	if err != nil || space <= file+passphrase {
		t.Fatalf("missing multipart space: %d, %v", space, err)
	}
	if got, err := importBodySpace(math.MaxInt-space, file, passphrase); err != nil || got != space {
		t.Fatalf("exact fill: %d, %v", got, err)
	}
	if _, err := importBodySpace(math.MaxInt-space+1, file, passphrase); err == nil {
		t.Fatal("accepted a one-byte overflow")
	}
}
