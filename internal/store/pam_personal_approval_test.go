// SPDX-License-Identifier: BUSL-1.1

package store

import "testing"

func TestPAMPersonalReviewCannotUseSoleOperatorStanding(t *testing.T) {
	for _, tc := range []struct {
		kind, action, reference string
		independent             bool
	}{
		{"pam", "activate", "pam-attestor:browser_session", true},
		{"pam", "activate", "pam-attestor:github_oidc", false},
		{"pam", "activate", "pam-subject:pam-attestor:browser_session", false},
		{"pam", "checkout", "pam-attestor:browser_session", false},
		{"other", "activate", "pam-attestor:browser_session", false},
		{MCPApprovalKind, MCPApprovalAction, "", true},
	} {
		r := OperationApprovalRequest{ResourceKind: tc.kind, Action: tc.action, EvidenceRefs: []string{"other", tc.reference}}
		if r.RequiresIndependentDecision() != tc.independent {
			t.Errorf("%s/%s %s: independent decision should be %t", tc.kind, tc.action, tc.reference, tc.independent)
		}
	}
}
