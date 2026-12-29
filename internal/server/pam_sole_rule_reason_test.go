// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A rule that approves its author's own request records the author's reason when there is one,
// and otherwise says who acted alone and why that was allowed.
func TestSoleOperatorRuleApprovalRecordsTheOperatorsReasonOrSaysWhoActedAlone(t *testing.T) {
	rule := store.PAMAutoApprovalRule{Name: "weekday-db", Revision: 3}
	if got := pamSoleRuleReason("ana@example.test", "  Fixing the failed backup job  ", rule); got != "Fixing the failed backup job" {
		t.Fatalf("reason %q, want the operator's own reason", got)
	}
	got := pamSoleRuleReason("ana@example.test", "", rule)
	for _, part := range []string{"ana@example.test", "alone", "only operator", "weekday-db@3"} {
		if !strings.Contains(got, part) {
			t.Fatalf("reason %q lacks %q", got, part)
		}
	}
}
