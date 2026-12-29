// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

// The assembled server implements both issuer interfaces even on deployments
// without either mint. Verify the service behind each interface independently.
func TestServedMCPOptionalServices(t *testing.T) {
	for _, enabled := range []string{"none", "temporary", "workload", "draft"} {
		t.Run(enabled, func(t *testing.T) {
			h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
				switch enabled {
				case "temporary":
					d.EphemeralIssuance = EphemeralIssuanceConfig{
						Enabled: true, TrustDomain: "served.test", DefaultTTL: 2 * time.Second,
						MaxTTL: 5 * time.Second, ApprovalTTL: time.Minute, RequiredApprovals: 1,
						Attestors: []attest.Attestor{servedEphemeralAttestor{}},
					}
				case "workload":
					d.AttestedIssuance = AttestedIssuanceConfig{
						Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute,
						MaxTTL: time.Hour, Attestors: []attest.Attestor{&countingAttestedPreviewAttestor{}},
					}
				case "draft":
					d.AIModel = aimodel.New(&draftingModel{}, nil)
				}
			})
			const tools = "/api/v1/mcp/tools"
			planner := seedScopedTokenSubject(t, h.store, h.tenant, "planner", "certs:issue", "certs:request", "certs:read", "owners:read", "graph:read", "changes:write", "capabilities:read")
			reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader", "owners:read")
			services := map[string]struct{ tool, provider string }{
				"previewAttestedSVID":        {"rest_preview_attested_svid", "workload"},
				"previewEphemeralCredential": {"rest_preview_ephemeral_credential", "temporary"},
				"issueEphemeralCredential":   {"rest_issue_ephemeral_credential", "temporary"},
				"draftChangeSet":             {"rest_draft_change_set", "draft"},
			}
			for _, actor := range []struct {
				token   string
				allowed bool
			}{{planner, true}, {reader, false}} {
				code, raw := doBearer(t, h.ts, http.MethodGet, tools, actor.token, "", nil)
				var catalog struct {
					Tools                []string
					Descriptions, Impact map[string]string
				}
				if code != http.StatusOK || json.Unmarshal(raw, &catalog) != nil {
					t.Fatalf("tool catalog HTTP %d", code)
				}
				for _, s := range services {
					want := actor.allowed && enabled == s.provider
					_, described := catalog.Descriptions[s.tool]
					_, classified := catalog.Impact[s.tool]
					if slices.Contains(catalog.Tools, s.tool) != want || described != want || classified != want {
						t.Errorf("catalog and metadata for %s must agree on visibility %t", s.tool, want)
					}
				}
				if actor.allowed {
					for _, name := range []string{"rest_ai_query", "rest_ai_rca", "rest_plan_change_set"} {
						if !slices.Contains(catalog.Tools, name) {
							t.Errorf("missing deterministic operation %s", name)
						}
					}
				}
			}
			code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/capabilities", planner, "", nil)
			var caps struct {
				Operations []struct {
					ID                  string `json:"operation_id"`
					State, Code, Detail string
				}
			}
			if code != http.StatusOK || json.Unmarshal(raw, &caps) != nil {
				t.Fatalf("capabilities HTTP %d", code)
			}
			for id, s := range services {
				found := false
				for _, op := range caps.Operations {
					if op.ID != id {
						continue
					}
					found = true
					if enabled == s.provider {
						if op.State != "allowed" {
							t.Errorf("%s state = %s, want allowed", id, op.State)
						}
					} else if op.State != "unavailable" || op.Code != "dependency_not_configured" || op.Detail == "" {
						t.Errorf("%s state = %s, want unavailable with setup guidance", id, op.State)
					}
				}
				if !found {
					t.Errorf("operation missing from capabilities: %s", id)
				}
			}
			if enabled != "none" && enabled != "temporary" {
				return
			}
			const issue = tools + "/rest_issue_ephemeral_credential"
			body := map[string]any{"body": map[string]any{
				"request_id": "temporary-service-trial", "method": "stub_ephemeral",
				"public_key_pem": servedAttestedPublicKeyPEM(t), "payload_base64": "Z2VudWluZQ==", "ttl_seconds": 3,
			}}
			code, raw = doBearer(t, h.ts, http.MethodPost, issue, reader, "unrelated-request", body)
			if code != http.StatusForbidden || strings.Contains(string(raw), "not enabled") || strings.Contains(string(raw), "not configured") {
				t.Fatalf("unrelated reader must see only a denial, HTTP %d", code)
			}
			code, _ = doBearer(t, h.ts, http.MethodPost, issue, planner, "optional-request", body)
			wantStatus, wantCount := http.StatusServiceUnavailable, 0
			if enabled == "temporary" {
				wantStatus, wantCount = http.StatusAccepted, 1
			}
			if code != wantStatus {
				t.Errorf("new review HTTP %d, want %d", code, wantStatus)
			}
			reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
			code, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
			var queue struct{ Items []mcpReviewRow }
			if code != http.StatusOK || json.Unmarshal(raw, &queue) != nil || len(queue.Items) != wantCount || h.hasEvent(t, "mcp.tool.rest.proposed") != (wantCount == 1) || h.hasEvent(t, "mcp.tool.authorized") {
				t.Errorf("expected %d pending reviews and no dispatch, HTTP %d, got %d reviews", wantCount, code, len(queue.Items))
			}
		})
	}
}
