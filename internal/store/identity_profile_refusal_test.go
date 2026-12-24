// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The sentence kept for a refused issuance is at most 512 bytes and never cuts a
// character in two.
func TestBoundProfileRefusalReason(t *testing.T) {
	if got := BoundProfileRefusalReason("  profile \"x\" v1 requires RSA keys of at least 3072 bits, got 2048  "); got != `profile "x" v1 requires RSA keys of at least 3072 bits, got 2048` {
		t.Fatalf("a short sentence changed: %q", got)
	}
	long := strings.Repeat("é", 400)
	got := BoundProfileRefusalReason(long)
	if len(got) > MaxProfileRefusalBytes || !utf8.ValidString(got) || len(got) < MaxProfileRefusalBytes-1 {
		t.Fatalf("bounded sentence is %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}
