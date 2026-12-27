// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Use the same reader through both transports. All data enters through the
// orchestrator, including two disagreements at the same instant.
func TestServedMCPOwnershipQueues(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 60 })
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "Orders", "private@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"alpha", "bravo", "charlie"} {
		id, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindSecret, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id.ID)
	}
	now := time.Now().UTC()
	var conflicts []projections.OwnershipConflictRecord
	for i, field := range []string{"environment", "application_id", "service"} {
		conflicts = append(conflicts, projections.OwnershipConflictRecord{Field: field, CurrentValue: "private-current", IncomingValue: "private-incoming", CurrentSource: "manual", IncomingSource: "csv-import", IncomingRef: "private-ref", CurrentAttested: i != 0})
	}
	err = h.srv.orch.ReconcileOwnership(ctx, h.tenant, projections.OwnershipReconciled{OwnerID: owner.ID, Source: "csv-import", SourceRef: "private-ref", ObservedAt: now, Conflicts: conflicts})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e, err := h.srv.orch.GrantOwnershipException(ctx, h.tenant, ids[0], "private-reason", "private-actor", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if _, err = h.srv.orch.RevokeOwnershipException(ctx, h.tenant, ids[0], e.ID, "private-revoke", "private-reviewer"); err != nil {
				t.Fatal(err)
			}
		}
	}
	const other = "22222222-2222-4222-8222-222222222225"
	registerServedTenantID(t, h, other, "neighbor")
	reader := seedScopedToken(t, h.store, h.tenant, "owners:read", "certs:read")
	neighbor := seedScopedToken(t, h.store, other, "owners:read", "certs:read")
	wrong := seedScopedToken(t, h.store, h.tenant, "identities:read")
	const tools = "/api/v1/mcp/tools/"
	const owners = "/api/v1/owners/"
	type page struct {
		mcpToolResult
		Next      string `json:"next_cursor"`
		Truncated bool   `json:"truncated"`
	}
	var foreignCursor string
	for _, tc := range []struct{ tool, path, kind, key string }{
		{"rest_list_unowned_identities", owners + "unowned", "identity", "identity_id"},
		{"rest_list_ownership_conflicts", owners + "ownership-conflicts", "ownership_conflict", "id"},
		{"rest_list_ownership_exceptions", "/api/v1/identities/" + ids[0] + "/ownership-exceptions", "ownership_exception", "id"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			path := tools + tc.tool
			args := map[string]any{}
			if tc.kind == "ownership_exception" {
				args["path_params"] = map[string]string{"id": ids[0]}
			}
			call := func(token string, query map[string]string, want int) page {
				t.Helper()
				args["query"] = query
				status, raw := aiReq(t, h, http.MethodPost, path, token, args)
				var result page
				if status != want || bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte("@example.test")) {
					t.Fatalf("invalid or unsafe response HTTP %d, want %d", status, want)
				}
				if want == 200 && (json.Unmarshal(raw, &result) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0) {
					t.Fatal("invalid MCP schema")
				}
				return result
			}
			call(wrong, nil, 403)
			// The neighbor's own access key is a record that nobody answers for; nothing of
			// this tenant shows.
			got := call(neighbor, nil, 200)
			if slices.ContainsFunc(got.Findings, func(f mcpFinding) bool { return f.Kind != "record_without_owner" }) || got.Sufficient == nil || !*got.Sufficient {
				t.Fatal("empty neighbor list misreported")
			}
			for _, bad := range []map[string]string{{"q": "alpha"}, {"cursor": "bad"}, {"limit": "0"}, {"limit": "501"}} {
				call(reader, bad, 400)
			}
			if foreignCursor != "" {
				call(reader, map[string]string{"cursor": foreignCursor}, 400)
			}
			var cursor string
			seen := map[string]bool{}
			for n := 0; n < 2; n++ {
				q := map[string]string{"limit": "2"}
				url := tc.path + "?limit=2"
				if cursor != "" {
					q["cursor"] = cursor
					url += "&cursor=" + cursor
				}
				code, raw := aiReq(t, h, http.MethodGet, url, reader, nil)
				var rest struct {
					Items []map[string]any `json:"items"`
					Next  string           `json:"next_cursor"`
				}
				if code != 200 || json.Unmarshal(raw, &rest) != nil || len(rest.Items) != 2-n || (rest.Next != "") != (n == 0) {
					t.Fatalf("bad REST page %d, HTTP %d, %d rows, next %t", n, code, len(rest.Items), rest.Next != "")
				}
				got := call(reader, q, 200)
				// Records from elsewhere in the inventory follow the identities of the first page.
				got.Findings = slices.DeleteFunc(got.Findings, func(f mcpFinding) bool {
					return f.Kind == "record_without_owner" || f.Kind == "certificate_without_owner"
				})
				if len(got.Findings) != len(rest.Items) || got.Next != rest.Next || got.Truncated != (n == 0) || got.Sufficient == nil || *got.Sufficient != (n == 1) {
					t.Fatalf("ownership page %d lost rows or continuation", n)
				}
				for i, row := range rest.Items {
					f := got.Findings[i]
					if f.Kind != tc.kind || f.FindingID != tc.kind+":"+row[tc.key].(string) || seen[f.FindingID] || len(f.EvidenceIDs) != 1 || f.EvidenceIDs[0] != f.FindingID {
						t.Fatal("duplicate or misidentified evidence")
					}
					seen[f.FindingID] = true
					a := f.Attributes
					switch f.Kind {
					case "identity":
						if row["owner_id"] != owner.ID || a["owner_id"] != owner.ID {
							t.Fatal("ownership review cannot identify the responsible directory entry")
						}
						if a["ownership_gap"] != row["reason"] || a["name"] != row["name"] {
							t.Fatal("missing gap or identity")
						}
					case "ownership_conflict":
						if a["field"] != row["field"] || a["owner_id"] != owner.ID || a["change_refused"] == "" || (a["change_refused"] == "true") != row["current_attested"] {
							t.Fatal("lost disposition")
						}
					case "ownership_exception":
						if a["identity_id"] != ids[0] || a["active"] == "" || (a["active"] == "true") != row["active"] || a["expires_at"] == "" || (a["revoked_at"] != "") != (row["revoked_at"] != nil) {
							t.Fatal("incorrect exception status")
						}
					}
				}
				cursor = got.Next
				if n == 0 {
					foreignCursor = cursor
					call(neighbor, map[string]string{"cursor": cursor}, 400)
					call(reader, map[string]string{"cursor": "0" + cursor}, 400)
					if tc.kind == "ownership_exception" {
						args["path_params"] = map[string]string{"id": ids[1]}
						call(reader, map[string]string{"cursor": cursor}, 400)
						args["path_params"] = map[string]string{"id": ids[0]}
					}
				}
			}
		})
	}
	const schedule = tools + "rest_get_cmdb_reconcile_schedule"
	check := func(state string) {
		t.Helper()
		code, raw := aiReq(t, h, http.MethodPost, schedule, reader, map[string]any{})
		var got page
		if code != 200 || json.Unmarshal(raw, &got) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || len(got.Findings) != 1 || got.Findings[0].Attributes["coverage_status"] != state || strings.Contains(string(raw), "private-") {
			t.Fatalf("bad %s schedule response HTTP %d", state, code)
		}
	}
	check("not_configured")
	if err := h.srv.orch.ConfigureCMDBSchedule(ctx, h.tenant, projections.CMDBScheduleConfigured{InstanceURL: "https://private-endpoint.example.test", TokenRef: "secret://private-token", CIQuery: "private-filter", IntervalSeconds: 600, Execution: "relay"}); err != nil {
		t.Fatal(err)
	}
	check("paused")
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing audit record")
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	code, raw := aiReq(t, h, http.MethodPost, schedule, reader, map[string]any{})
	if code != 503 || bytes.Contains(raw, []byte("paused")) {
		t.Fatalf("result visible without audit HTTP %d", code)
	}
}
