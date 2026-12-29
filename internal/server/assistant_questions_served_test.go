// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/assistant"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// attributeOfAny returns the named attribute of the first finding of a kind that has it.
func attributeOfAny(result quotedResult, kind, name string) string {
	for _, f := range result.Findings {
		if (kind == "" || f.Kind == kind) && f.Attributes[name] != "" {
			return f.Attributes[name]
		}
	}
	return ""
}

// The questions of an ordinary day, asked with a read-only key for an assistant: the tool
// that a model finds first answers each with names, or says what it did not look at.
func TestServedAssistantAnswersTheQuestionsOfADay(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 200 })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "questions-admin", "*")
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "Payments team", "payments@example.test")
	if err != nil {
		t.Fatal(err)
	}
	for i, body := range []map[string]any{
		{"pem": answersCertificatePEM(t, "owned.questions.example.test"), "owner_id": owner.ID},
		{"pem": answersCertificatePEM(t, "bare.questions.example.test")},
	} {
		if status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates", admin, "import-"+string(rune('a'+i)), body); status >= 300 {
			t.Fatalf("import: %d %s", status, raw)
		}
	}
	key, _ := makeAssistantKey(t, h, admin, "questions", assistant.ReadScopes()...)

	// Every tool of the table is offered to a key that holds its scopes.
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", key, "", nil)
	var listing struct {
		Tools []string `json:"tools"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &listing) != nil {
		t.Fatalf("tool list: %d %s", status, raw)
	}
	for _, question := range assistant.Questions() {
		if !slices.Contains(listing.Tools, question.Tool) {
			t.Errorf("%q: no tool %s", question.Question, question.Tool)
		}
	}

	ask := func(token, tool string, args map[string]any) (quotedResult, string) {
		t.Helper()
		result, raw := callMCPTool(t, h, token, tool, args)
		return result, string(raw)
	}
	certificates, body := ask(key, "rest_list_certificates", map[string]any{"query": map[string]any{"q": "owned.questions"}})
	if attributeOfAny(certificates, "certificate", "owner_name") != "Payments team" || attributeOfAny(certificates, "certificate", "owner_contact") != "payments@example.test" {
		t.Errorf("who answers for it: %s", body)
	}
	unowned, body := ask(key, "rest_list_unowned_identities", nil)
	if !strings.Contains(attributeOfAny(unowned, "certificate_without_owner", "subject"), "bare.questions") || strings.Contains(body, "owned.questions.example") {
		t.Errorf("which have no owner: %s", body)
	}
	issued, body := ask(key, "rest_list_ca_authorities", nil)
	if attributeOfAny(issued, "issued_by", "certificates") != "2" || !strings.Contains(attributeOfAny(issued, "issued_by", "issuer"), "Answers Test CA") {
		t.Errorf("which authority issued what: %s", body)
	}
	health, body := ask(key, "rest_get_certificate_health", nil)
	if attributeOfAny(health, "installation_health", "core_services_ready") == "" || attributeOfAny(health, "home", "renewals_failed") != "0" {
		t.Errorf("healthy, and what to do today: %s", body)
	}
	roles, body := ask(key, "rest_list_access_roles", nil)
	if count := attributeOfAny(roles, "role", "permission_count"); count == "" || !strings.Contains(body, "certs:read") {
		t.Errorf("what may a role do: %s", body)
	}
	inventory, body := ask(key, "crypto_inventory", nil)
	if !strings.Contains(inventory.Text, "2 quantum-vulnerable") {
		t.Errorf("post-quantum: %s", body)
	}

	// Without the scope that names owners, the answer says what it did not look at.
	narrow, _ := makeAssistantKey(t, h, admin, "narrow", "certs:read")
	certificates, body = ask(narrow, "rest_list_certificates", map[string]any{"query": map[string]any{"q": "owned.questions"}})
	if !strings.Contains(certificates.Text, "owners:read") || attributeOfAny(certificates, "certificate", "owner_name") != "" {
		t.Errorf("hidden owners are not named: %s", body)
	}
	// A tool that would refuse is not offered.
	graphOnly, _ := makeAssistantKey(t, h, admin, "graph", "graph:read")
	status, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", graphOnly, "", nil)
	if status != http.StatusOK || strings.Contains(string(raw), `"explain_incident"`) || strings.Contains(string(raw), `"get_blast_radius"`) {
		t.Errorf("graph:read alone is offered tools that refuse it: %d", status)
	}

	// The record holds a search of the tools and a call that could not run.
	if status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools?q=secret+rotation", key, "", nil); status != http.StatusOK {
		t.Fatalf("search: %d %s", status, raw)
	}
	if status, _ := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_list_certificates", key, map[string]any{"query": map[string]any{"nonsense": "1"}}); status != http.StatusBadRequest {
		t.Fatalf("an unknown filter = %d", status)
	}
	searched, refused := false, false
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		data := string(e.Data)
		searched = searched || (e.Type == "mcp.tool.call" && strings.Contains(data, `"search_tools"`))
		refused = refused || (e.Type == "mcp.tool.denied" && strings.Contains(data, "arguments"))
		return nil
	}); err != nil || !searched || !refused {
		t.Fatalf("recorded search %v, refused call %v (%v)", searched, refused, err)
	}
	audit, body := ask(key, "rest_search_audit", map[string]any{"query": map[string]any{"type": "certificate.recorded", "since": "2020-01-01T00:00:00+05:30"}})
	if attributeOfAny(audit, "audit_event", "actor") == "" || attributeOfAny(audit, "audit_event", "object_serial") == "" || !strings.Contains(attributeOfAny(audit, "audit_event", "local_time"), "+05:30") {
		t.Errorf("what changed, by whom: %s", body)
	}
}

// A changed call never ends the request that somebody approved for the exact first one.
func TestServedAssistantVariantDoesNotEndAnApprovedRequest(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 200 })
	maker := seedScopedTokenSubject(t, h.store, h.tenant, "variant-maker", "*")
	// An administrator's access key with named scopes, not the wildcard.
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "variant-reviewer", "*")
	lister := seedScopedTokenSubject(t, h.store, h.tenant, "variant-lister", "access:write", "keys:approve")
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "Payments", "payments@example.test")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := makeAssistantKey(t, h, maker, "variant", "owners:read", "owners:write")
	update := func(idem, name string) (int, string, string) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_update_owner", key, idem, map[string]any{
			"path_params": map[string]any{"id": owner.ID},
			"body":        map[string]any{"kind": "team", "name": name, "email": "payments@example.test"},
		})
		var proposal struct {
			Request string `json:"approval_request_id"`
		}
		_ = json.Unmarshal(raw, &proposal)
		return status, proposal.Request, string(raw)
	}
	status, first, body := update("variant-one", "Payments platform")
	if status != http.StatusAccepted || first == "" {
		t.Fatalf("proposal: %d %s", status, body)
	}
	// Whoever administers access sees what an assistant proposes, with an access key too.
	if status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", lister, "", nil); status != http.StatusOK || !strings.Contains(string(raw), first) {
		t.Fatalf("the proposal is not listed: %d %s", status, raw)
	}
	read := func() (string, string) {
		t.Helper()
		row := servedApprovalRow(t, h, reviewer, first)
		return row.Status, row.Digest
	}
	_, digest := read()
	if status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+first+"/approvals", reviewer, "variant-approve", map[string]any{"intent_digest": digest}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, raw)
	}

	if status, other, body := update("variant-one", "Payments and billing"); status != http.StatusConflict || other != "" || !strings.Contains(body, "another") {
		t.Fatalf("another call under the same key: %d %s", status, body)
	}
	status, second, body := update("variant-two", "Payments and billing")
	if status != http.StatusAccepted || second == "" || second == first {
		t.Fatalf("another call under a new key: %d %s", status, body)
	}
	if state, _ := read(); state != "approved" {
		t.Fatalf("the approved request is %q after a later proposal", state)
	}
	if status, _, body := update("variant-one", "Payments platform"); status != http.StatusOK {
		t.Fatalf("the approved call: %d %s", status, body)
	}
	if state, _ := read(); state != "consumed" {
		t.Fatalf("the approved request is %q after its call", state)
	}
}
