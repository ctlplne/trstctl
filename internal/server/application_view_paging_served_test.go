// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/mcpserver"
)

// Read the application through the operator's scoped MCP session, so
// an HTTP receipt or an omitted section cannot satisfy a history check.
func readApplicationMCP(t *testing.T, h *servedHarness, tok, id string) []mcpFinding {
	t.Helper()
	const tool = "rest_get_identity_application_view"
	code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, tok, map[string]any{"path_params": map[string]string{"id": id}})
	var r mcpToolResult
	if code != http.StatusOK || json.Unmarshal(raw, &r) != nil || r.Tool != tool || r.Sufficient == nil || !*r.Sufficient || len(r.Findings) == 0 || r.Findings[0].Kind != "identity_application" || r.Findings[0].Attributes["identity_id"] != id || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
		t.Fatalf("missing application evidence, HTTP %d", code)
	}
	return r.Findings
}

// TestServedApplicationViewPagesEveryApprovalAndAlertA244L3 is A244-L3's
// Done-when (served): the application view read the identity's newest ten
// approvals, and its alerts only among the tenant's latest two hundred
// notifications, so an older approval or alert was out of reach. The view
// now names a cursor for each, and two routes continue them: approvals by
// keyset, alerts by a bounded scan of the tenant's notifications that says
// where it stopped. With twelve approvals, twelve recent alerts, 5,100 other
// notifications and one old alert before them, the view shows the newest ten
// of each with a cursor; the approvals' next page holds the other two and
// ends; the alerts' next pages hold the other two recent alerts (the scan
// stopping at its budget) and then the old alert, and end. Every alert is
// the identity's, none twice; a bad cursor is refused; another identity's
// pages are not found.
func TestServedApplicationViewPagesEveryApprovalAndAlertA244L3(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey("application-history")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40; d.AuditSigningKey = signer })
	ctx := t.Context()
	// Its own tenant: it writes thousands of notifications.
	const tenant = "a2440003-44a3-4a44-8a44-0000a2440003"
	registerServedTenantID(t, h, tenant, "A244-L3 tenant")
	tok := seedScopedTokenSubject(t, h.store, tenant, "a244l3-reader", "owners:write", "identities:read", "identities:write", "certs:issue", "notifications:read")
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", tok, "a244l3-owner", map[string]any{"kind": "workload", "name": "a244l3-app"})
	var owner struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &owner) != nil {
		t.Fatalf("owner = %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", tok, "a244l3-identity", map[string]any{"owner_id": owner.ID, "kind": "x509", "name": "a244l3.app.test"})
	var identity struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &identity) != nil {
		t.Fatalf("identity = %d %s", status, raw)
	}
	id := identity.ID

	// Twelve approval requests, a minute apart.
	if _, err := h.store.SystemPool().Exec(ctx, `INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id,
		action, requester, required_approvals, status, created_at, expires_at, updated_at)
		SELECT $1, gen_random_uuid(), 'sha256:a244l3-' || g, 'identity', $2, 'issue', 'a244l3-requester', 1, 'pending',
			now() - make_interval(mins => 20 - g), now() + interval '1 day', now()
		FROM generate_series(1, 12) g`, tenant, id); err != nil {
		t.Fatal(err)
	}
	// One old alert, 5,100 notifications for another identity, then twelve
	// recent alerts: delivered, so no worker touches them.
	notify := func(identityID, key string, n int) {
		t.Helper()
		if _, err := h.store.SystemPool().Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, delivered_at)
			SELECT $1::uuid, 'notification.webhook', convert_to(json_build_object('kind', 'renewal_failed', 'tenant_id', ($1::uuid)::text, 'identity_id', $2::text)::text, 'UTF8'),
				'a244l3-' || $3 || '-' || g, 'delivered', now()
			FROM generate_series(1, $4) g`, tenant, identityID, key, n); err != nil {
			t.Fatal(err)
		}
	}
	notify(id, "old", 1)
	notify(uuid.NewString(), "other", 5100)
	notify(id, "recent", 12)

	type approval struct {
		ID        string    `json:"id"`
		CreatedAt time.Time `json:"created_at"`
	}
	type alert struct {
		ID string `json:"id"`
	}
	get := func(path string, out any) int {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, path, tok, nil)
		if status == http.StatusOK {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s: %v %s", path, err, raw)
			}
		}
		return status
	}
	var view struct {
		Approvals           []approval `json:"approvals"`
		ApprovalsNextCursor string     `json:"approvals_next_cursor"`
		Alerts              []alert    `json:"alerts"`
		AlertsNextCursor    string     `json:"alerts_next_cursor"`
	}
	if status := get("/api/v1/identities/"+id+"/application", &view); status != http.StatusOK {
		t.Fatalf("view = %d", status)
	}
	if len(view.Approvals) != 10 || view.ApprovalsNextCursor == "" || len(view.Alerts) != 10 || view.AlertsNextCursor == "" {
		t.Fatalf("view = %d approvals (cursor %q), %d alerts (cursor %q); want ten of each with cursors",
			len(view.Approvals), view.ApprovalsNextCursor, len(view.Alerts), view.AlertsNextCursor)
	}
	if !slices.IsSortedFunc(view.Approvals, func(a, b approval) int { return b.CreatedAt.Compare(a.CreatedAt) }) {
		t.Fatalf("approvals are not newest first: %+v", view.Approvals)
	}

	// Two auditors can export the same inventory. Only the one who
	// reviews certificate operations should see the ten newest decisions
	// or learn that the export omitted older approvals.
	t.Run("signed application history", func(t *testing.T) {
		for _, tc := range []struct {
			role string
			want bool
		}{{"access:approve", false}, {"certs:issue", true}} {
			reader := seedScopedTokenSubject(t, h.store, tenant, "inventory-"+tc.role, "identities:read", "certs:read", "connectors:read", "risk:read", tc.role)
			signed := servedCycloneDX17(t, h, reader, "/api/v1/identities/"+id+"/application/cbom", pin, 0)
			var export struct {
				Bill cbom.CycloneDXBOM `json:"bom"`
			}
			if json.Unmarshal(signed, &export) != nil {
				t.Fatal("invalid inventory envelope")
			}
			found := false
			for _, property := range export.Bill.Metadata.Properties {
				if property.Name != cbom.ApplicationEvidenceProperty {
					continue
				}
				var record struct {
					Identity  string     `json:"identity_id"`
					Approvals []approval `json:"approvals"`
					Unknown   []string   `json:"unknown"`
				}
				if found || json.Unmarshal([]byte(property.Value), &record) != nil || record.Identity != id {
					t.Fatal("missing or repeated identity in signed inventory")
				}
				found = true
				if slices.Contains(record.Unknown, "approvals_unavailable") == tc.want || slices.Contains(record.Unknown, "older_approvals_excluded") != tc.want {
					t.Errorf("incorrect approval coverage for %s", tc.role)
				}
				if tc.want {
					if !slices.Equal(record.Approvals, view.Approvals) {
						t.Error("signed approval history differs from application view")
					}
				} else if len(record.Approvals) != 0 || bytes.Contains(signed, []byte(view.Approvals[0].ID)) {
					t.Error("privileged access reviewer received certificate decisions in the signed export")
				}
			}
			if !found {
				t.Fatal("missing signed application evidence")
			}
		}
	})

	// Approvals: the next page holds the other two, older, and ends.
	var approvals struct {
		Items      []approval `json:"items"`
		NextCursor string     `json:"next_cursor"`
	}
	if status := get("/api/v1/identities/"+id+"/application/approvals?cursor="+url.QueryEscape(view.ApprovalsNextCursor), &approvals); status != http.StatusOK ||
		len(approvals.Items) != 2 || approvals.NextCursor != "" || !approvals.Items[0].CreatedAt.Before(view.Approvals[9].CreatedAt) {
		t.Fatalf("approvals page = %d %+v", status, approvals)
	}

	// Alerts: the scan's budget, then the old alert.
	seen := map[string]bool{}
	for _, a := range view.Alerts {
		seen[a.ID] = true
	}
	var page struct {
		Items      []alert `json:"items"`
		NextCursor string  `json:"next_cursor"`
	}
	cursor, pages := view.AlertsNextCursor, 0
	var sizes []int
	for cursor != "" {
		page.Items, page.NextCursor = nil, ""
		if status := get("/api/v1/identities/"+id+"/application/alerts?cursor="+url.QueryEscape(cursor), &page); status != http.StatusOK {
			t.Fatalf("alerts page %d = %d", pages+1, status)
		}
		for _, a := range page.Items {
			if seen[a.ID] {
				t.Fatalf("alert %s listed twice", a.ID)
			}
			seen[a.ID] = true
		}
		sizes = append(sizes, len(page.Items))
		cursor = page.NextCursor
		if pages++; pages > 5 {
			t.Fatal("the alerts never end")
		}
	}
	if len(seen) != 13 || !slices.Equal(sizes, []int{2, 1}) {
		t.Fatalf("alerts read %d over pages of %v; want 13 (ten, two as the scan's budget ends, then the old one)", len(seen), sizes)
	}
	var rows int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND id = ANY($2::bigint[])
		AND convert_from(payload, 'UTF8')::jsonb->>'identity_id' = $3`, tenant, a244l3OutboxIDs(t, tenant, seen), id).Scan(&rows); err != nil || rows != 13 {
		t.Fatalf("%d of the listed alerts are the identity's (%v)", rows, err)
	}

	// A bad cursor is refused; another identity's pages are not found.
	for _, path := range []string{"/approvals?cursor=not-a-cursor", "/alerts?cursor=not-a-cursor"} {
		if status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/application"+path, tok, nil); status != http.StatusBadRequest {
			t.Fatalf("%s = %d %s; want 400", path, status, raw)
		}
	}
	for _, path := range []string{"/approvals", "/alerts"} {
		if status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+uuid.NewString()+"/application"+path, tok, nil); status != http.StatusNotFound {
			t.Fatalf("another identity's %s = %d %s; want 404", path, status, raw)
		}
	}

	// The application view must preserve the identity permission checks. Test the
	// two independent cursors against the same sparse history as the REST client.
	t.Run("MCP application history", func(t *testing.T) {
		onlyID := seedScopedTokenSubject(t, h.store, tenant, "application-basic", "identities:read")
		other := seedScopedTokenSubject(t, h.store, h.tenant, "application-neighbor", "identities:read", "certs:issue", "notifications:read")
		const summary = "rest_get_identity_application_view"
		const alertsTool = "rest_list_identity_application_alerts"
		const approvalsTool = "rest_list_identity_application_approvals"
		checkCall := func(t *testing.T, token, tool string, query map[string]string, want int) ([]mcpFinding, string) {
			t.Helper()
			c, b := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, map[string]any{"path_params": map[string]string{"id": id}, "query": query})
			if c != want {
				t.Fatalf("%s HTTP %d want %d", tool, c, want)
			}
			if bytes.Contains(b, []byte("a244l3-requester")) || bytes.Contains(b, []byte("a244l3-other-")) || bytes.Contains(b, []byte("intent_digest")) {
				t.Fatalf("%s exposed requester, operation digest or unrelated metadata", tool)
			}
			if c != http.StatusOK {
				return nil, ""
			}
			var result struct {
				mcpToolResult
				NextCursor string `json:"next_cursor"`
				Truncated  bool   `json:"truncated"`
			}
			if json.Unmarshal(b, &result) != nil || result.Tool != tool || result.Sufficient == nil || *result.Sufficient != (result.NextCursor == "") || result.Truncated != (result.NextCursor != "") || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), b)) != 0 {
				t.Fatalf("%s did not return a complete page or valid continuation", tool)
			}
			for _, f := range result.Findings {
				if f.Kind == "rest_response" {
					t.Fatalf("%s returned a receipt instead of application evidence", tool)
				}
			}
			return result.Findings, result.NextCursor
		}
		// A separate reviewer role may approve access sessions without being
		// allowed to inspect certificate decisions. Do not suggest unusable tools.
		for _, test := range []struct {
			role, token       string
			alerts, approvals bool
		}{
			{"basic", onlyID, false, false},
			{"all", tok, true, true},
			{"alerts", seedScopedTokenSubject(t, h.store, tenant, "application-notices", "identities:read", "notifications:read"), true, false},
			{"certificates", seedScopedTokenSubject(t, h.store, tenant, "application-issuer", "identities:read", "certs:issue"), false, true},
			{"secrets", seedScopedTokenSubject(t, h.store, tenant, "application-secrets", "identities:read", "secrets:write"), false, false},
			{"keys", seedScopedTokenSubject(t, h.store, tenant, "application-keys", "identities:read", "keys:approve"), false, false},
			{"ssh", seedScopedTokenSubject(t, h.store, tenant, "application-ssh", "identities:read", "ssh:krl.adopt"), false, false},
			{"access", seedScopedTokenSubject(t, h.store, tenant, "application-access", "identities:read", "access:approve"), false, false},
		} {
			t.Run(test.role, func(t *testing.T) {
				code, raw := aiReq(t, h, http.MethodGet, "/api/v1/mcp/tools", test.token, nil)
				var catalog struct {
					Tools        []string          `json:"tools"`
					Descriptions map[string]string `json:"descriptions"`
					Impact       map[string]any    `json:"impact"`
				}
				if code != http.StatusOK || json.Unmarshal(raw, &catalog) != nil {
					t.Fatalf("tools HTTP %d", code)
				}
				for name, visible := range map[string]bool{summary: true, alertsTool: test.alerts, approvalsTool: test.approvals} {
					_, impact := catalog.Impact[name]
					if slices.Contains(catalog.Tools, name) != visible || (catalog.Descriptions[name] != "") != visible || impact != visible {
						t.Errorf("catalog and history access disagree for %s, expected visible=%v", name, visible)
					}
				}
				app := "/api/v1/identities/" + id + "/application"
				var sections struct {
					Approvals       []approval `json:"approvals"`
					Alerts          []alert    `json:"alerts"`
					ApprovalsCursor string     `json:"approvals_next_cursor"`
					AlertsCursor    string     `json:"alerts_next_cursor"`
				}
				code, raw = secretsReq(t, h, http.MethodGet, app, test.token, nil)
				if code != http.StatusOK || json.Unmarshal(raw, &sections) != nil {
					t.Fatalf("application %d", code)
				}
				if (len(sections.Alerts) > 0) != test.alerts || (sections.AlertsCursor != "") != test.alerts ||
					(len(sections.Approvals) > 0) != test.approvals || (sections.ApprovalsCursor != "") != test.approvals {
					t.Errorf("unexpected application sections. Alerts %d, approvals %d", len(sections.Alerts), len(sections.Approvals))
				}
				for route, visible := range map[string]bool{"/alerts": test.alerts, "/approvals": test.approvals} {
					want := http.StatusForbidden
					if visible {
						want = http.StatusOK
					}
					code, _ = secretsReq(t, h, http.MethodGet, app+route, test.token, nil)
					if code != want {
						t.Errorf("REST %s HTTP %d want %d", route, code, want)
					}
					name := alertsTool
					if route == "/approvals" {
						name = approvalsTool
					}
					checkCall(t, test.token, name, nil, want)
				}
			})
		}
		call := func(token, tool string, query map[string]string, want int) ([]mcpFinding, string) {
			t.Helper()
			return checkCall(t, token, tool, query, want)
		}
		for _, tool := range []string{alertsTool, approvalsTool} {
			call(onlyID, tool, nil, 403)
			call(other, tool, nil, 404)
			call(tok, tool, map[string]string{"cursor": "not-a-cursor"}, 400)
			call(tok, tool, map[string]string{"limit": "1"}, 400)
		}
		call(other, summary, nil, 404)
		call(tok, summary, map[string]string{"cursor": "not-a-cursor"}, 400)
		records, next := call(onlyID, summary, nil, 200)
		if len(records) != 1 || next != "" {
			t.Fatal("expected one application")
		}
		basics := records[0].Attributes
		if basics["identity_id"] != id || basics["issuer_source"] != "platform" || basics["issuer_id"] != "trstctl-issuing-ca" || basics["inventory_state"] != "requested" {
			t.Fatal("lost application scope or issuer")
		}
		for _, key := range []string{"owner_id", "backend_state", "approval_count", "alert_count", "renewal_due", "target_id"} {
			if _, ok := basics[key]; ok {
				t.Fatalf("absent or restricted %s must not imply a known state", key)
			}
		}
		collect := func(tool string) ([]mcpFinding, []int) {
			t.Helper()
			var out []mcpFinding
			var sizes []int
			q := map[string]string{}
			for {
				rows, next := call(tok, tool, q, 200)
				out = append(out, rows...)
				sizes = append(sizes, len(rows))
				if next == "" {
					return out, sizes
				}
				if len(sizes) > 4 || next == q["cursor"] {
					t.Fatal("application history cursor loop")
				}
				q["cursor"] = next
			}
		}
		notices, ns := collect(alertsTool)
		if !slices.Equal(ns, []int{10, 2, 1}) {
			t.Fatalf("sparse alert page sizes %v", ns)
		}
		for _, f := range notices {
			key := f.Attributes["notification_id"]
			if !seen[key] || f.Kind != "application_alert" || f.Attributes["status"] != "sent" {
				t.Fatalf("unexpected or repeated alert with status %q", f.Attributes["status"])
			}
			delete(seen, key)
		}
		if len(seen) != 0 {
			t.Fatal("lost alerts")
		}
		decisions, ds := collect(approvalsTool)
		if !slices.Equal(ds, []int{10, 2}) {
			t.Fatalf("approval page sizes %v", ds)
		}
		for i, item := range append(view.Approvals, approvals.Items...) {
			a := decisions[i].Attributes
			if decisions[i].Kind != "application_approval" || a["approval_id"] != item.ID || a["approval_status"] != "pending" || a["approval_action"] != "issue" || a["created_at"] != item.CreatedAt.UTC().Format(time.RFC3339Nano) {
				t.Fatalf("MCP changed the approval at index %d", i)
			}
		}
		if err := h.log.Close(); err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{summary, alertsTool, approvalsTool} {
			code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, tok, map[string]any{"path_params": map[string]string{"id": id}})
			if code != http.StatusServiceUnavailable || bytes.Contains(raw, []byte("findings")) {
				t.Errorf("MCP %s returned application data without audit, HTTP %d", tool, code)
			}
		}
	})

	t.Log("A244L3_OK")
}

// a244l3OutboxIDs are the listed alerts' outbox row IDs.
// a244l3OutboxIDs turns the alert IDs the API showed into outbox row IDs.
func a244l3OutboxIDs(t *testing.T, tenantID string, m map[string]bool) []int64 {
	t.Helper()
	out := make([]int64, 0, len(m))
	for k := range m {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			t.Fatalf("alert id %q: %v", k, err)
		}
		out = append(out, rawOutboxID(t, tenantID, id))
	}
	return out
}
