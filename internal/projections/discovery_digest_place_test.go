// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A long path keeps its beginning and its file name: the file name is what tells two findings apart.
func TestDigestPlaceKeepsTheFileName(t *testing.T) {
	path := "/srv/" + strings.Repeat("a-deep-directory/", 12) + "keys/payments-2026.key"
	got := digestPlace(store.DiscoveryFinding{Ref: path})
	if len([]rune(got)) > digestText || !strings.HasPrefix(got, "/srv/") || !strings.HasSuffix(got, "keys/payments-2026.key") {
		t.Fatalf("place = %q", got)
	}
}
