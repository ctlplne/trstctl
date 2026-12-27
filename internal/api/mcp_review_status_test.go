// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMCPReviewStatusReturnsStateWithoutTheReviewPayload(t *testing.T) {
	const id = "77777777-7777-4777-8777-777777777777"
	const hidden = "confidential-review-details"
	at := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	encode := func(v any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	access := accessChangeRequestResponse{ID: id, Status: "denied", ApprovalCount: 1, RequiredApprovals: 2, RequestedAction: "grant", Risk: hidden, OwnerRef: hidden, Resource: hidden, Entitlement: hidden, Reason: hidden, RequesterSubject: hidden, UpdatedAt: at}
	approval := ApprovalRequestRecord{ID: id, ResourceKind: "secret", Action: "rotate", Status: "pending", ResourceID: hidden, IntentDigest: hidden, ResourceName: "payments-db", Reason: hidden, EvidenceRefs: []string{hidden}, RequiredApprovals: 2, CreatedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Hour).Format(time.RFC3339Nano)}
	scenario := rehearsalScenarioResponse{ID: id, Revision: 2, Kind: "target_outage", Name: hidden, UpdatedAt: at, CreatedBy: hidden}
	run := rehearsalRunResponse{ID: id, ScenarioID: id, ScenarioRevision: 1, Mode: "mocked_rehearsal", Status: "completed", Verdict: "matched", StartedBy: hidden, Detail: hidden, Label: hidden, StartedAt: at}
	for _, tc := range []struct {
		tool        string
		body        any
		field, want string
		more        bool
	}{
		{"rest_get_access_change_request", access, "status", "denied", false},
		{"rest_list_access_change_requests", map[string]any{"items": []any{access}, "next_cursor": "next"}, "requested_action", "grant", true},
		{"rest_list_approval_requests", approvalRequestList{Items: []ApprovalRequestRecord{approval}, NextCursor: "next"}, "action", "rotate", true},
		// What waits is named, as a quoted value.
		{"rest_list_approval_requests", approvalRequestList{Items: []ApprovalRequestRecord{approval}, NextCursor: "next"}, "about", "payments-db", true},
		{"rest_get_rehearsal_scenario", scenario, "revision", "2", false},
		{"rest_list_rehearsal_scenarios", map[string]any{"scenarios": []any{scenario}}, "kind", "target_outage", false},
		{"rest_list_rehearsal_runs", map[string]any{"runs": []any{run}}, "scenario_revision", "1", false},
		{"rest_get_rehearsal_run", run, "mode", "mocked_rehearsal", false},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			result, err := mcpInventoryResult(tc.tool, encode(tc.body))
			if err != nil || len(result.Findings) != 1 {
				t.Fatalf("one matching record required, err %v", err)
			}
			row := result.Findings[0]
			if row.Attributes[tc.field] != tc.want || !strings.Contains(row.FindingID, id) || bytes.Contains(encode(result), []byte(hidden)) {
				t.Fatal("wrong or unsafe review projection")
			}
			if result.Truncated != tc.more || result.Sufficient == nil || *result.Sufficient == tc.more || tc.more && result.NextCursor != "next" {
				t.Fatal("page completeness does not match the served page")
			}
		})
	}
	// Bounded histories have no cursor, so do not claim a complete result.
	rows := make([]rehearsalRunResponse, rehearsalListLimit)
	for i := range rows {
		rows[i] = run
	}
	capped, err := mcpInventoryResult("rest_list_rehearsal_runs", encode(map[string]any{"runs": rows}))
	if err != nil || capped.Sufficient == nil || *capped.Sufficient || !capped.Truncated {
		t.Fatal("capped history marked complete")
	}
	run.Mode = hidden
	if _, err := mcpInventoryResult("rest_get_rehearsal_run", encode(run)); err == nil {
		t.Fatal("unrecognized execution mode accepted")
	}
	approval.Action = "issue"
	if _, err := mcpInventoryResult("rest_list_approval_requests", encode(approvalRequestList{Items: []ApprovalRequestRecord{approval}})); err == nil {
		t.Fatal("unrecognized approval pair accepted")
	}
	for tool, query := range map[string]map[string]string{
		"rest_list_access_change_requests": {"status": "denied"},
		"rest_list_rehearsal_runs":         {"status": "completed"},
		"rest_list_approval_requests":      {"status": ""},
	} {
		if _, err := mcpInventoryViews[tool].query(mcpCallRequest{Query: query}); err == nil {
			t.Errorf("would silently broaden %s", tool)
		}
	}
}
