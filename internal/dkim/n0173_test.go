// SPDX-License-Identifier: BUSL-1.1

package dkim

import (
	"strings"
	"testing"
)

// N0173: emptyB must not rebuild the header once per tag.
func TestN0173EmptyBIsLinear(t *testing.T) {
	raw := []byte("DKIM-Signature: v=1; a=ed25519-sha256; d=x.example; s=s; h=from; bh=AAAA; b=BBBB" + strings.Repeat(";", 100000))
	allocs := testing.AllocsPerRun(3, func() { _ = emptyB(raw) })
	if allocs > 20 {
		t.Fatalf("emptyB made %v allocations for one header", allocs)
	}
	got := string(emptyB([]byte("DKIM-Signature: v=1; b=BBBB; d=x")))
	if got != "DKIM-Signature: v=1; b=; d=x" {
		t.Fatalf("emptyB = %q", got)
	}
}
