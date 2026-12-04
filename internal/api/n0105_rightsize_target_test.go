// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestN0105RightSizeTargetRefusesPathTricks proves a finding reference that
// would reshape the entitlement request path is refused.
func TestN0105RightSizeTargetRefusesPathTricks(t *testing.T) {
	for _, target := range []string{"../admin", "a/../b", "a/./b", "x%2f..%2fy", `a\b`, "a\nb", "a?x=1", "a#f", ""} {
		if rightSizeTargetSafe(target) {
			t.Errorf("target %q was accepted", target)
		}
	}
	for _, target := range []string{"identity/0b1f", "svc-account_7", "arn:aws:iam::1:role/x"} {
		if !rightSizeTargetSafe(target) {
			t.Errorf("target %q was refused", target)
		}
	}
	finding := nhiOverPrivilegeFinding{Ref: "../other"}
	if _, err := rightSizeFindingTarget(finding, ""); err == nil {
		t.Error("a finding whose ref holds a dot segment produced a target")
	}
}
