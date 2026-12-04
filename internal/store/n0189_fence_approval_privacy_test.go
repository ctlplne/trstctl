// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// TestN0189ErasureLeavesFenceApprovalIdentityIntact: a short erasure subject
// that occurs inside an approval's digest, action or keys must not rewrite
// them; only whole-token mentions in the free-text fields are replaced.
func TestN0189ErasureLeavesFenceApprovalIdentityIntact(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	approval := ApprovedTargetFenceApproval{
		RequestID: "req-a1", IntentDigest: "sha256:" + strings.Repeat("a", 64),
		ResourceKind: "code_signing_key", ResourceID: "release-a", Action: "sign",
		TargetVersion: 3, RequiredApprovals: 2,
		Reason: "asked by a, for the release", EvidenceRefs: []string{"ticket:a", "ticket:alpha"},
	}
	raw, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	// The raw-substring rewrite this replaced mangles the identity fields.
	if mangled, changed := events.PseudonymizeDataForSubject(raw, tenantID, "a"); !changed || strings.Contains(string(mangled), approval.IntentDigest) {
		t.Fatal("fixture no longer exercises the substring rewrite")
	}
	rewritten, changed, err := pseudonymizeFenceApproval(raw, tenantID, "a")
	if err != nil || !changed {
		t.Fatalf("rewrite = changed %v, err %v", changed, err)
	}
	var got ApprovedTargetFenceApproval
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if got.RequestID != approval.RequestID || got.IntentDigest != approval.IntentDigest ||
		got.ResourceKind != approval.ResourceKind || got.ResourceID != approval.ResourceID ||
		got.Action != approval.Action || got.TargetVersion != approval.TargetVersion {
		t.Fatalf("erasure rewrote the approved command's identity: %+v", got)
	}
	if strings.HasPrefix(got.Reason, "asked by a,") || got.EvidenceRefs[0] == "ticket:a" {
		t.Fatalf("whole-token subject survived: %q %q", got.Reason, got.EvidenceRefs)
	}
	if got.EvidenceRefs[1] != "ticket:alpha" || !strings.Contains(got.Reason, "for the release") {
		t.Fatalf("erasure changed text that only contains the subject's letters: %q %q", got.Reason, got.EvidenceRefs)
	}
	if _, changed, err := pseudonymizeFenceApproval(raw, tenantID, "sha256"); err != nil || changed {
		t.Fatalf("a subject naming the digest algorithm rewrote the approval: changed %v, err %v", changed, err)
	}
}

// TestN0189ReceiptSelectionUsesTokenBoundary: a receipt is selected only when
// a value holds the subject as a whole token, never for a key or a fragment.
func TestN0189ReceiptSelectionUsesTokenBoundary(t *testing.T) {
	snapshot := []byte(`{"action":"created","source":{"name":"build-farm","owner":"dana"}}`)
	for _, subject := range []string{"a", "action", "buil", "dan"} {
		if events.PrivacyJSONContainsSubject(snapshot, subject) {
			t.Errorf("subject %q selected an unrelated receipt", subject)
		}
	}
	if !events.PrivacyJSONContainsSubject(snapshot, "dana") {
		t.Fatal("a receipt naming the subject was not selected")
	}
}
