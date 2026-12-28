// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
)

// A mail about an erasure cannot be erased with the person, so it does not name them.
func TestApprovalNoticeOfAnErasureDoesNotNameThePerson(t *testing.T) {
	notice := approvalNoticeDetail(projections.ApprovalRequested{
		ResourceKind: "privacy_subject", ResourceID: "0123456789ab", ResourceName: "dana.leaver", Action: "erase",
		Requester: "first-admin", Reason: "Dana Leaver asked", Facts: []string{"dana.leaver@example.test"},
	})
	for _, name := range []string{"dana", "Dana"} {
		if strings.Contains(notice, name) {
			t.Fatalf("the notice names the person:\n%s", notice)
		}
	}
	if !strings.Contains(notice, "first-admin asks to erase the records of a person") {
		t.Fatalf("notice:\n%s", notice)
	}
}
