// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// After a revocation that trstctl answers with a replacement, the answer says what became of
// the old record, so nobody looks for something to retire.
func TestRevokedButServedNoticeSaysNothingIsLeftToRetire(t *testing.T) {
	notice := revokedButServedNotice([]string{"shop.example.test"}, "keyCompromise")
	for _, want := range []string{"keeps the revoked certificate in its history", "nothing is left to retire"} {
		if !strings.Contains(notice, want) {
			t.Errorf("notice %q does not say %q", notice, want)
		}
	}
	if kept := revokedButServedNotice([]string{"shop.example.test"}, "cessationOfOperation"); strings.Contains(kept, "left to retire") {
		t.Errorf("a revocation that is not replaced talks of retiring: %q", kept)
	}
}
