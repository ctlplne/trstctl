// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMCPOwnerActionSummary(t *testing.T) {
	const tool = "rest_list_owner_remediation_actions"
	const owner = "c4b4c840-733a-438c-8992-9eabaf94560d"
	view, ok := mcpInventoryViews[tool]
	if !ok || view.scoped == nil {
		t.Fatal("missing filtered queue read")
	}
	req := mcpCallRequest{Query: map[string]string{"owner_id": owner}}
	if q, err := view.query(req); err != nil || q["owner_id"] != owner {
		t.Fatal("lost requested owner")
	}
	for _, q := range []map[string]string{{"owner": "wrong"}, {"owner_id": ""}, {"owner_id": " " + owner}, {"owner_id": "malformed"}, {"owner_id": "00000000-0000-0000-0000-000000000000"}} {
		if _, err := view.query(mcpCallRequest{Query: q}); err == nil {
			t.Fatal("accepted ambiguous filter")
		}
	}
	item := ownerRemediationAction{ID: "private-encoded-ref", OwnerID: owner, OwnerName: "private-person", OwnerEmail: "private@example.test", Target: "private-receiver", Action: "right_size", Status: "open", Severity: "critical"}
	done := item
	done.Status = "accepted"
	done.ID = "private-second"
	done.RemediationRunID = "private-run"
	queue := ownerRemediationQueueResponse{GeneratedAt: time.Now().UTC(), Status: "served", Capability: ownerRemediationCapability, Items: []ownerRemediationAction{item, done}}
	queue.Summary = ownerRemediationSummaryFor(queue.Items)
	run := func() (mcpCallResponse, error) {
		t.Helper()
		raw, err := json.Marshal(queue)
		if err != nil {
			t.Fatal(err)
		}
		return view.result(tool, req, raw)
	}
	got, err := run()
	if err != nil || got.Sufficient == nil || !*got.Sufficient || len(got.Findings) != 1 {
		t.Fatal("missing owner queue totals")
	}
	a := got.Findings[0].Attributes
	if a["owner_id"] != owner || a["total"] != "2" || a["open"] != "1" || a["accepted"] != "1" || a["open_critical"] != "1" || a["critical"] != "2" {
		t.Fatal("queue mixed acceptance and completion")
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "@example.test") {
		t.Fatal("private action details escaped")
	}
	queue.Items[0].OwnerID = "another-owner"
	if _, err := run(); err == nil {
		t.Fatal("accepted other owner in filtered results")
	}
	queue.Items[0] = item
	queue.Items[1].RemediationRunID = ""
	if _, err := run(); err == nil {
		t.Fatal("accepted without run reference")
	}
	queue.Items[1] = done
	queue.Summary.Open++
	if _, err := run(); err == nil {
		t.Fatal("accepted mismatched queue counts")
	}
}

func TestMCPOwnerAttributionSummary(t *testing.T) {
	const tool = "rest_list_ownership_attribution"
	view, ok := mcpInventoryViews[tool]
	if !ok || view.scoped == nil {
		t.Fatal("missing attribution read")
	}
	if _, err := view.query(mcpCallRequest{Query: map[string]string{"owner_id": "unsupported"}}); err == nil {
		t.Fatal("silently dropped owner filter")
	}
	snapshot := ownershipAttributionResponse{GeneratedAt: time.Now().UTC(), Coverage: ownershipAttributionCoverage, Complete: true, Summary: map[string]int{"total": 2, "user": 1, "human_owner": 1, "attributed": 1, "orphaned": 1},
		Items: []ownershipAttributionItem{
			{ID: "private-object", TenantID: "tenant", AttributionSource: "metadata_owner", AttributionStatus: "attributed", Owner: &ownershipAttributionOwner{ID: "private-id", TenantID: "tenant", Name: "private-name", Email: "private@example.test", Kind: "user"}},
			{ID: "private-orphan", TenantID: "tenant", AttributionSource: "unresolved_owner_id", AttributionStatus: "orphaned"},
		}}
	run := func() (mcpCallResponse, error) {
		t.Helper()
		body, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return view.result(tool, mcpCallRequest{}, body)
	}
	got, err := run()
	if err != nil || got.Sufficient == nil || !*got.Sufficient || len(got.Findings) != 1 {
		t.Fatal("missing attribution totals")
	}
	a := got.Findings[0].Attributes
	if a["total"] != "2" || a["attributed"] != "1" || a["from_metadata"] != "1" || a["human_owner"] != "1" || a["unresolved_references"] != "1" || a["orphaned"] != "1" {
		t.Fatal("inaccurate ownership totals")
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "@example.test") {
		t.Fatal("private attribution returned")
	}
	snapshot.Items[0].Owner.TenantID = "another-tenant"
	if _, err := run(); err == nil {
		t.Fatal("accepted mismatched owner tenant")
	}
	snapshot.Items[0].Owner.TenantID = "tenant"
	snapshot.Summary["attributed"] = 0
	if _, err := run(); err == nil {
		t.Fatal("accepted stale counts")
	}
	snapshot.Summary = map[string]int{}
	snapshot.Items = nil
	got, err = run()
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Attributes["total"] != "0" {
		t.Fatal("empty inventory lost its zero count")
	}
}
