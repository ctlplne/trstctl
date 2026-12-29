// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// Native audit batches can append a decoy event and queue an alert. The same
// operation through MCP must require write opt-in and independent review.
func TestServedMCPKubernetesAuditContract(t *testing.T) {
	const name = "rest_report_kubernetes_audit_events"
	const tools = "/api/v1/mcp/tools"
	for _, tc := range []struct {
		name   string
		setup  func(*Deps)
		writes bool
	}{{"read-only", withAIEnabled(), false}, {"reviewed", withMCPWriteToolsEnabled(), true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOperatingServedHarness(t, config.Protocols{}, tc.setup, func(d *Deps) { d.AIRateMax = 20 })
			caller := seedScopedTokenSubject(t, h.store, h.tenant, "audit-reporter", "decoys:events.report")
			status, raw := doBearer(t, h.ts, http.MethodGet, tools, caller, "", nil)
			var catalog struct {
				Tools    []string
				Impact   map[string]string
				ReadOnly bool `json:"read_only"`
			}
			if status != http.StatusOK || json.Unmarshal(raw, &catalog) != nil {
				t.Fatalf("catalog HTTP %d", status)
			}
			if !tc.writes {
				if slices.Contains(catalog.Tools, name) || catalog.Impact[name] != "" || !catalog.ReadOnly {
					t.Fatal("read-only catalog included audit intake")
				}
				return
			}
			if !slices.Contains(catalog.Tools, name) || catalog.Impact[name] != "destructive" || catalog.ReadOnly {
				t.Fatal("audit intake must require independent review")
			}
			batch := map[string]any{"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": []any{}}
			args := map[string]any{"path_params": map[string]string{"cluster": "lab"}, "body": batch}
			if code, _ := doBearer(t, h.ts, http.MethodPost, tools+"/"+name, caller, "", args); code != http.StatusBadRequest {
				t.Fatalf("missing request key HTTP %d", code)
			}
			code, raw := doBearer(t, h.ts, http.MethodPost, tools+"/"+name, caller, "review-lab-batch", args)
			var proposal struct {
				Outcome string
				ID      string `json:"approval_request_id"`
			}
			if code != http.StatusAccepted || json.Unmarshal(raw, &proposal) != nil || proposal.Outcome != "proposed" || proposal.ID == "" || h.hasEvent(t, "mcp.tool.authorized") {
				t.Fatalf("expected pending proposal HTTP %d", code)
			}
			reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
			code, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
			var queue struct{ Items []mcpReviewRow }
			if code != http.StatusOK || json.Unmarshal(raw, &queue) != nil || len(queue.Items) != 1 || queue.Items[0].ID != proposal.ID || queue.Items[0].IntentDigest == "" {
				t.Fatalf("pending queue HTTP %d", code)
			}
			code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+proposal.ID+"/approvals", reviewer, "allow-lab-batch", map[string]any{"intent_digest": queue.Items[0].IntentDigest})
			if code != http.StatusOK {
				t.Fatalf("independent review HTTP %d", code)
			}
			for range 2 {
				if code, _ := doBearer(t, h.ts, http.MethodPost, tools+"/"+name, caller, "review-lab-batch", args); code != http.StatusOK {
					t.Fatalf("authorized replay HTTP %d", code)
				}
			}
			if !h.hasEvent(t, "mcp.tool.authorized") {
				t.Fatal("missing recorded authorization")
			}
		})
	}
}
func TestServedKubernetesAuditRequestReplay(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	caller := seedScopedTokenSubject(t, h.store, h.tenant, "cluster-audit", "decoys:events.report")
	const path = "/api/v1/secrets/honeytokens/kubernetes/clusters/lab/audit-events"
	const key = "kubernetes-audit-page"
	batch := map[string]any{"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": []any{}}
	for range 2 {
		if code, _ := doBearer(t, h.ts, http.MethodPost, path, caller, key, batch); code != http.StatusOK {
			t.Fatalf("audit report HTTP %d", code)
		}
	}
	batch["items"] = []map[string]any{{"stage": "ResponseComplete"}}
	if code, _ := doBearer(t, h.ts, http.MethodPost, path, caller, key, batch); code != http.StatusConflict {
		t.Fatalf("different batch under same key HTTP %d", code)
	}
}
