// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0351ScopedSyncDestinationOverlap proves the approval gate covers the
// destination: the same, nested and enclosing prefixes on one target overlap,
// a sibling or another target does not.
func TestC0351ScopedSyncDestinationOverlap(t *testing.T) {
	approved := store.SecretScopedSync{Target: "vault", DestinationPrefix: "apps/shop/"}
	for _, c := range []struct {
		target, prefix string
		want           bool
	}{
		{"vault", "apps/shop", true},
		{"vault", "apps/shop/prod", true},
		{"vault", "apps", true},
		{"vault", "", true},
		{"vault", "apps/shopper", false},
		{"vault", "apps/other", false},
		{"other", "apps/shop", false},
	} {
		if got := scopedSyncDestinationsOverlap(approved, c.target, c.prefix); got != c.want {
			t.Errorf("%s %q = %v, want %v", c.target, c.prefix, got, c.want)
		}
	}
}
