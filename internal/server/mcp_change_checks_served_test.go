// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/mcpserver"
)

// servedEvents lists the payloads of the events of one type in the tenant.
func servedEvents(t *testing.T, h *servedHarness, eventType string) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.Type == eventType && e.TenantID == h.tenant {
			var payload map[string]any
			_ = json.Unmarshal(e.Data, &payload)
			out = append(out, payload)
		}
		return nil
	}); err != nil {
		t.Fatalf("replay events: %v", err)
	}
	return out
}

func pendingReviews(t *testing.T, h *servedHarness, reviewer string) []mcpReviewRow {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil {
		t.Fatalf("review queue status %d", status)
	}
	return queue.Items
}

// Nothing is proposed that cannot run: a refusal comes at once, names what is
// wrong, leaves the approvers' queue empty and leaves the record of a refused
// tool.
func TestServedMCPChangeIsRefusedBeforeItIsProposed(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-preflight-admin", "*")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-preflight-writer", "notifications:read", "notifications:write", "changes:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-preflight-reader", "notifications:read")
	call := func(token, tool, key string, args map[string]any) (int, string) {
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, key, args)
		return status, string(raw)
	}
	for name, tc := range map[string]struct {
		token  string
		tool   string
		args   map[string]any
		status int
		says   string
	}{
		"a channel that is no family":   {writer, "rest_create_notification_channel", map[string]any{"body": map[string]any{"id": "suite-hook-x", "channel_type": "webhook"}}, 400, "body.id must be one of"},
		"a policy id that is no UUID":   {writer, "rest_create_notification_routing_policy", map[string]any{"body": map[string]any{"id": "nope", "name": "x"}}, 400, "body.id must be a UUID"},
		"a change set without a digest": {writer, "rest_apply_change_set", map[string]any{"body": map[string]any{"change_set": map[string]any{"name": "x"}}}, 400, "body.plan_digest is required"},
		"a caller that may not":         {reader, "rest_create_notification_channel", map[string]any{"body": map[string]any{"id": "webhook", "channel_type": "webhook", "enabled": false}}, 403, "notifications:write"},
	} {
		status, body := call(tc.token, tc.tool, "preflight-"+strings.ReplaceAll(name, " ", "-"), tc.args)
		if status != tc.status || !strings.Contains(body, tc.says) {
			t.Errorf("%s: %d %s, want %d saying %q", name, status, body, tc.status, tc.says)
		}
	}
	if h.hasEvent(t, "mcp.tool.rest.proposed") || len(pendingReviews(t, h, reviewer)) != 0 {
		t.Fatal("a change that cannot run was proposed")
	}
	refused := map[float64]bool{}
	for _, record := range servedEvents(t, h, "mcp.tool.rest") {
		if status, ok := record["status"].(float64); ok {
			refused[status] = true
		}
	}
	if !refused[400] || !refused[403] {
		t.Fatalf("the refusals left the records %v", refused)
	}
}

// A reviewed erasure can be approved: the proposal changes nothing that the
// review counted, so the approved call matches it and runs once. The erasure
// needs the event protection that the other served erasure tests build.
func TestServedMCPReviewedErasureCanBeApproved(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const tenantID = "11111111-1111-1111-1111-111111111111"
	const subject = "erase-me@example.test"
	st := newServerTestStore(t)
	auditKey, err := jose.GenerateRSASigningKey("mcp-erasure-audit")
	if err != nil {
		t.Fatalf("generate audit key: %v", err)
	}
	log, protection, err := openConfiguredEventSourceFixture(t, eventProtectionRuntimeConfigFixture(t), st, auditKey, false, nil)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	defer func() { _ = protection.Close() }()
	registerServerTestTenant(t, st, log, tenantID, "acme")
	requester := seedServedAPIToken(t, ctx, st, tenantID, "mcp-erasure-requester", []string{
		string(authz.OwnersWrite), string(authz.PrivacyRead), string(authz.PrivacyWrite), string(authz.AccessWrite),
	})
	reviewer := seedServedAPIToken(t, ctx, st, tenantID, "mcp-erasure-admin", []string{string(authz.Wildcard)})
	srv, err := Build(ctx, Deps{Store: st, Log: log, AuditSigningKey: auditKey, eventProtection: protection,
		EnableAISurface: true, EnableMCPWriteTools: true, AIMCPIdentity: "spiffe://trstctl/mcp-server", AIRateMax: 50})
	if err != nil {
		_ = log.Close()
		t.Fatalf("build server: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	if status, raw := doBearer(t, ts, http.MethodPost, "/api/v1/owners", requester, "create-erasure-owner", map[string]string{"kind": "user", "name": subject, "email": subject}); status != http.StatusCreated {
		t.Fatalf("create owner = %d %s", status, raw)
	}
	review := map[string]string{"subject": subject, "reason": "data subject request"}
	reviewed := reviewedErasure(t, ts, requester, review)
	const tool, key = "/api/v1/mcp/tools/rest_erase_privacy_subject", "erase-through-mcp"
	args := map[string]any{"body": reviewed}
	status, raw := doBearer(t, ts, http.MethodPost, tool, requester, key, args)
	if status != http.StatusAccepted {
		t.Fatalf("proposal = %d %s", status, raw)
	}
	if after := reviewedErasure(t, ts, requester, review); after["reviewed_fingerprint"] != reviewed["reviewed_fingerprint"] {
		t.Fatal("the proposal changed what the review counted")
	}
	status, raw = doBearer(t, ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil || len(queue.Items) != 1 {
		t.Fatalf("pending reviews = %d %s", status, raw)
	}
	if strings.Contains(string(raw), subject) || !strings.Contains(string(raw), "e***@example.test") {
		t.Fatalf("the request that asks for an erasure must name its subject masked: %s", raw)
	}
	if status, raw := doBearer(t, ts, http.MethodPost, "/api/v1/approval-requests/"+queue.Items[0].ID+"/approvals", reviewer, "approve-erasure", map[string]any{"intent_digest": queue.Items[0].IntentDigest}); status != http.StatusOK {
		t.Fatalf("approval = %d %s", status, raw)
	}
	if after := reviewedErasure(t, ts, requester, review); after["reviewed_fingerprint"] != reviewed["reviewed_fingerprint"] {
		t.Fatal("the approval changed what the review counted")
	}
	status, raw = doBearer(t, ts, http.MethodPost, tool, requester, key, args)
	if status != http.StatusCreated {
		var seen []string
		_ = log.Replay(ctx, 0, func(e events.Event) error {
			if e.TenantID == tenantID && (strings.HasPrefix(e.Type, "mcp.") || strings.HasPrefix(e.Type, "privacy.") || strings.HasPrefix(e.Type, "approval")) {
				seen = append(seen, e.Type)
			}
			return nil
		})
		t.Fatalf("approved erasure = %d %s, want 201; events %v", status, raw, seen)
	}
	if replay, _ := doBearer(t, ts, http.MethodPost, tool, requester, key, args); replay != http.StatusCreated {
		t.Fatalf("repeating the approved erasure = %d", replay)
	}
	erased := 0
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type == "privacy.subject.erased" && e.TenantID == tenantID {
			erased++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if erased != 1 {
		t.Fatalf("the erasure ran %d times", erased)
	}
}

// A token that may only read is offered no tool that changes something.
func TestServedMCPReadOnlyTokenSeesNoChange(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	var reads []string
	for _, name := range authz.KnownPermissions() {
		if strings.HasSuffix(name, ":read") {
			reads = append(reads, name)
		}
	}
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-all-reads", reads...)
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", reader, "", nil)
	var listing struct {
		ReadOnly bool                        `json:"read_only"`
		Tools    []string                    `json:"tools"`
		Impact   map[string]mcpserver.Impact `json:"impact"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &listing) != nil || len(listing.Tools) < 100 {
		t.Fatalf("listing = %d with %d tools", status, len(listing.Tools))
	}
	for _, tool := range listing.Tools {
		if listing.Impact[tool] != mcpserver.Read {
			t.Errorf("%s is offered to a token that can only read", tool)
		}
	}
	if !listing.ReadOnly {
		t.Error("the listing does not say it is read only")
	}
	for _, tool := range []string{"rest_report_secret_delivery", "rest_update_own_profile"} {
		if status, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, reader, "k-"+tool, map[string]any{}); status != http.StatusNotFound {
			t.Errorf("%s answers %d, want 404", tool, status)
		}
	}
	if h.hasEvent(t, "mcp.tool.rest.proposed") {
		t.Fatal("a read-only token opened an approval request")
	}
}

// A call of a native change tool that is refused leaves the record of a
// refused tool, as every route-backed tool does.
func TestServedMCPRefusedNativeChangeLeavesARecord(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-native-reader", "identities:read")
	for _, tool := range []string{"issue_certificate", "rotate_certificate"} {
		status, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, reader, "native-"+tool, map[string]any{"identity_id": "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10"})
		if status != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403", tool, status)
		}
	}
	seen := map[string]string{}
	for _, record := range servedEvents(t, h, "mcp.tool.denied") {
		seen[record["tool"].(string)], _ = record["reason"].(string)
	}
	if seen["issue_certificate"] != "forbidden" || seen["rotate_certificate"] != "forbidden" {
		t.Fatalf("records of refused tools: %v", seen)
	}
}

// A change tells what it made, a number in query is taken, and a wrong type is
// named by argument.
func TestServedMCPChangeAnswersWithWhatItMade(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	token := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-facts-writer", "owners:read", "owners:write")
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_create_owner", token, "create-facts-owner",
		map[string]any{"body": map[string]any{"kind": "workload", "name": "facts-owner"}})
	var made mcpCallResult
	if status != http.StatusCreated || json.Unmarshal(raw, &made) != nil || len(made.Findings) != 1 {
		t.Fatalf("create owner = %d %s", status, raw)
	}
	attrs := made.Findings[0].Attributes
	if attrs["id"] == "" || !strings.Contains(attrs["name"], "facts-owner") || strings.Contains(made.Text, "omitted") {
		t.Fatalf("the answer does not name what was made: %s", raw)
	}
	if !h.hasEvent(t, "mcp.tool.rest.started") {
		t.Fatal("the change was not recorded before it ran")
	}
	status, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_list_owners", token, "", map[string]any{"query": map[string]any{"limit": 1}})
	if status != http.StatusOK {
		t.Fatalf("a numeric limit = %d %s", status, raw)
	}
	status, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_list_owners", token, "", map[string]any{"query": map[string]any{"limit": map[string]any{"n": 1}}})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "query.limit must be text, a number or true or false") || strings.Contains(string(raw), "Go struct") {
		t.Fatalf("a wrong type = %d %s", status, raw)
	}
}

type mcpCallResult struct {
	Text     string `json:"text"`
	Findings []struct {
		Attributes map[string]string `json:"attributes"`
	} `json:"findings"`
}
