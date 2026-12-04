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

// N0173: an oversized or tag-flooded DKIM-Signature field is refused before
// the tag list is parsed.
func TestN0173SignatureFieldBounded(t *testing.T) {
	head := "DKIM-Signature: v=1; a=ed25519-sha256; d=x.example; s=s; h=from; bh=AAAA; b=BBBB"
	for name, raw := range map[string]string{
		"long":   head + "; z=" + strings.Repeat("a", 17<<10),
		"floods": head + strings.Repeat(";x=1", 100),
	} {
		if _, err := parseSignature([]byte(raw)); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if _, err := parseSignature([]byte(head)); err != nil {
		t.Fatalf("ordinary signature refused: %v", err)
	}
}
