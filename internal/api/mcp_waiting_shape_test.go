// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/approval"
)

// Every command that waits for a second decision names its request in the same members, so a
// proposal can be made from any of them.
func TestWaitingAnswersNameTheirRequestInOneShape(t *testing.T) {
	const id = "7d1c2f0e-3b52-4f0a-9d5e-0f6a3c1b2a44"
	codesign := (&ApprovalRequiredError{Resource: "key-1", RequestID: id, IntentDigest: "abc", Reason: "waits", Disposition: ApprovalDispositionPending}).problem()
	if codesign.status != http.StatusForbidden || codesign.ext["code"] != CodeSigningApprovalCode ||
		codesign.ext["approval_request_id"] != id || codesign.ext["approval_status"] != ApprovalDispositionPending {
		t.Fatalf("code-signing refusal = %d %v; want 403 with code, approval_request_id and approval_status", codesign.status, codesign.ext)
	}
	if !strings.Contains(codesign.detail, "approval_required:key-1 request_id="+id) {
		t.Fatalf("code-signing refusal text %q lost the form that clients read", codesign.detail)
	}
	body := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, tc := range map[string]struct {
		status int
		body   []byte
		want   string
	}{
		"profile receipt":  {http.StatusAccepted, body(newProfileApprovalResponse(&approval.Request{ID: id})), id},
		"migration start":  {http.StatusAccepted, body(migrationStartPending{Code: "migration_approval_required", ApprovalRequestID: id, ApprovalStatus: "pending"}), id},
		"denied migration": {http.StatusAccepted, body(migrationStartPending{Code: "migration_approval_required", ApprovalRequestID: id, ApprovalStatus: "denied"}), ""},
		"receipt of a job": {http.StatusAccepted, []byte(`{"job_id":"` + id + `"}`), ""},
		"no code":          {http.StatusAccepted, []byte(`{"approval_request_id":"` + id + `","approval_status":"pending"}`), ""},
		"code-signing 403": {http.StatusForbidden, body(codesign.ext), id},
		"other status":     {http.StatusOK, body(codesign.ext), ""},
	} {
		got, waits := mcpApprovalProposal(tc.status, tc.body)
		if got != tc.want || waits != (tc.want != "") {
			t.Errorf("%s: proposal = %q, %v; want %q", name, got, waits, tc.want)
		}
	}
}
