// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

// Always inspect the owner using an ordinary GET. A new proposal, a refusal
// and a successful write must be distinguishable without trusting the tool.
func TestServedMCPReviewBoundToOneOperation(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 50 })
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-operation-admin", "*")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-operation-author", "owners:read", "owners:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-operation-reader", "owners:read")
	peer := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-operation-peer", "owners:read", "owners:write")
	owner := func(name string) string {
		return servedCreateID(t, h, requester, "create-"+name, "/api/v1/owners", map[string]any{"kind": "workload", "name": name})
	}
	one, two := owner("first-reviewed"), owner("other-reviewed")
	const op = "/api/v1/mcp/tools/rest_delete_owner"
	const key = "independent-op"
	status, _ := doBearer(t, h.ts, http.MethodPost, op, reader, key, map[string]any{"path_params": map[string]string{"id": one}})
	if status != http.StatusForbidden || h.hasEvent(t, "mcp.tool.rest.proposed") {
		t.Fatalf("owner reader status %d, want 403 before proposing", status)
	}
	original := proposeOwnerDeletion(t, h, requester, reviewer, one, key)
	status, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+original.ID+"/approvals", reviewer, "review-first-owner", map[string]any{"intent_digest": original.IntentDigest})
	if status != http.StatusOK {
		t.Fatalf("review = %d", status)
	}
	otherCaller := proposeOwnerDeletion(t, h, peer, reviewer, one, key)
	// The key belongs to the first call: another target needs a key of its own.
	if status, raw := doBearer(t, h.ts, http.MethodPost, op, requester, key, map[string]any{"path_params": map[string]string{"id": two}}); status != http.StatusConflict {
		t.Fatalf("another target under the same key = %d %s, want 409", status, raw)
	}
	otherTarget := proposeOwnerDeletion(t, h, requester, reviewer, two, "independent-op-two")
	if original.ID == otherCaller.ID || original.ID == otherTarget.ID || otherTarget.ID == otherCaller.ID {
		t.Fatal("a different principal or target reused an existing decision")
	}
	for _, id := range []string{one, two} {
		if status, _ := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+id, reviewer, "", nil); status != http.StatusOK {
			t.Fatalf("a different proposal affected a live owner, status %d", status)
		}
	}
	if h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatal("a changed proposal spent an existing authorization")
	}
	status, raw := doBearer(t, h.ts, http.MethodPost, op, requester, key, map[string]any{"path_params": map[string]string{"id": one}})
	if status != http.StatusOK || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
		t.Fatalf("exact request = %d, want a valid receipt", status)
	}
	for id, want := range map[string]int{one: http.StatusNotFound, two: http.StatusOK} {
		if status, _ := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+id, reviewer, "", nil); status != want {
			t.Fatalf("owner after approved call = %d, want %d", status, want)
		}
	}
}

func TestServedMCPChangedArgumentsRequireReview(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 50 })
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-change-requester", "owners:read", "owners:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-change-admin", "*")
	id := servedCreateID(t, h, requester, "create-change-record", "/api/v1/owners", map[string]any{"kind": "workload", "name": "original-owner"})
	key := "update-disposable-owner"
	call := func(name string) (int, []byte) {
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_update_owner", requester, key, map[string]any{"path_params": map[string]string{"id": id}, "body": map[string]string{"kind": "workload", "name": name}})
	}
	propose := func(name string) string {
		t.Helper()
		status, raw := call(name)
		var result struct {
			ApprovalID string `json:"approval_request_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal(raw, &result) != nil || result.ApprovalID == "" || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
			t.Fatalf("proposing owner change = %d, want a pending review", status)
		}
		return result.ApprovalID
	}
	first := propose("reviewed")
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil || len(queue.Items) != 1 {
		t.Fatalf("pending review list = %d, rows %d", status, len(queue.Items))
	}
	review := queue.Items[0]
	if review.IntentDigest == "" || review.ID != first {
		t.Fatalf("owner change review = %d", status)
	}
	status, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+first+"/approvals", reviewer, "approve-update", map[string]any{"intent_digest": review.IntentDigest})
	if status != http.StatusOK {
		t.Fatalf("approve change = %d", status)
	}
	if status, _ := call("changed"); status != http.StatusConflict {
		t.Fatalf("another body under the same key = %d, want 409", status)
	}
	key = "update-disposable-owner-changed"
	if fresh := propose("changed"); fresh == first {
		t.Fatal("different body reused the existing approval")
	}
	status, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+id, requester, "", nil)
	var record struct{ Name string }
	if status != http.StatusOK || json.Unmarshal(raw, &record) != nil || record.Name != "original-owner" || h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatalf("unapproved replacement changed the owner, status %d", status)
	}
	// The later proposal stands beside the approved one, which still runs.
	key = "update-disposable-owner"
	if status, body := call("reviewed"); status != http.StatusOK {
		t.Fatalf("the approved update after a later proposal = %d %s", status, body)
	}
}
