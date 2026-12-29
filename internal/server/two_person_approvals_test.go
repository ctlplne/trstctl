// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// Every gate defaults to the two-person way (the requester plus one approver),
// keeps a configured count, and keeps two approvers under regulated governance.
func TestTwoPersonApprovalsDefaultsToOneApproverUnlessRegulated(t *testing.T) {
	for _, tc := range []struct {
		configured int
		regulated  bool
		want       int
	}{
		{0, false, 1}, {-1, false, 1}, {1, false, 1}, {3, false, 3},
		{0, true, 2}, {1, true, 2}, {2, true, 2}, {4, true, 4},
	} {
		if got := twoPersonApprovals(tc.configured, tc.regulated); got != tc.want {
			t.Errorf("twoPersonApprovals(%d, %v) = %d, want %d", tc.configured, tc.regulated, got, tc.want)
		}
	}
}
