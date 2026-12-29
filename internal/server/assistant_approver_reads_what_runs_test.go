// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// waitingAssistantRow is one waiting request as the reviewer's page gets it.
func waitingAssistantRow(t *testing.T, h *servedHarness, reviewer, id string) (digest, page string) {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?limit=100", reviewer, "", nil)
	var queue struct{ Items []json.RawMessage }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil {
		t.Fatalf("read the queue: %d %s", status, raw)
	}
	for _, item := range queue.Items {
		var row servedApproval
		if json.Unmarshal(item, &row) == nil && row.ID == id {
			return row.Digest, string(item)
		}
	}
	t.Fatalf("request %s is not in the queue", id)
	return "", ""
}

func proposeAssistantBody(t *testing.T, h *servedHarness, key, tool, idem, body string) string {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, key, idem, map[string]any{"body": json.RawMessage(body)})
	var proposal struct {
		Request string `json:"approval_request_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal(raw, &proposal) != nil || proposal.Request == "" {
		t.Fatalf("%s: %d %s", tool, status, raw)
	}
	return proposal.Request
}

// approveAndRunAssistantBody approves a request as the reviewer and makes the same call again.
func approveAndRunAssistantBody(t *testing.T, h *servedHarness, reviewer, key, tool, idem, body, id, digest string) (int, []byte) {
	t.Helper()
	if status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+id+"/approvals", reviewer, "approve-"+idem, map[string]any{"intent_digest": digest}); status >= 300 {
		t.Fatalf("approve: %d %s", status, raw)
	}
	return doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, key, idem, map[string]any{"body": json.RawMessage(body)})
}

// The approver reads a request decoded into a map, in which the last of two equal names wins.
// The operation decodes the same bytes into its own types, where the second adds to the
// first. Such a request is refused before anybody is asked.
func TestAssistantRequestSaysEachFieldOnce(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	maker := seedScopedTokenSubject(t, h.store, h.tenant, "maker", "*")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	key, _ := makeAssistantKey(t, h, maker, "chat", "provider-permissions:write", "owners:write", "access:read")

	const body = `{"operations":{"enroll":"allow","export":"allow","offboard":"allow"},"operations":{"brand":"allow"}}`
	for tool, sent := range map[string]string{
		"rest_put_provider_permissions": body,
		"rest_create_owner":             `{"kind":"team","name":"a","email":"a@example.test","Email":"b@example.test"}`,
	} {
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, key, "twice-"+tool, map[string]any{"body": json.RawMessage(sent)})
		if status != http.StatusBadRequest || !strings.Contains(string(raw), "twice") {
			t.Errorf("%s with a field twice = %d %.300s", tool, status, raw)
		}
	}
	_, queue := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?limit=100", reviewer, "", nil)
	if !strings.Contains(string(queue), `"items":[]`) {
		t.Errorf("somebody was asked: %s", queue)
	}
}

// A text is left out of what the approver reads when it holds the words of a certificate
// request (also in a comment), and when its last line is an SSH public key.
func TestAssistantRequestShowsEveryTextToTheApprover(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		d.EnablePolicyGate = true
		d.AIRateMax = 100
	})
	maker := seedScopedTokenSubject(t, h.store, h.tenant, "maker", "*")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	key, _ := makeAssistantKey(t, h, maker, "chat", "policy:read", "policy:write", "owners:read", "owners:write")
	const sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJhXCy0E7FuLmQvqr5w696QWXkDQoMckAGMv/lXfNcg web"
	for name, one := range map[string]struct {
		tool   string
		body   map[string]string
		hidden string
	}{
		"a policy with the words in a comment": {"rest_create_policy_version",
			map[string]string{"kind": "lifecycle", "module": "package trstctl.policy\n# CERTIFICATE REQUEST-----\ndefault allow := true\n"}, "allow := true"},
		"a policy that ends with a key": {"rest_create_policy_version",
			map[string]string{"kind": "lifecycle", "module": "package trstctl.policy\ndefault allow := true\nkeys := `\n" + sshKey + "`"}, "allow := true"},
		"the name of an owner": {"rest_create_owner",
			map[string]string{"kind": "team", "name": "Everybody CERTIFICATE REQUEST-----", "email": "web@example.test"}, "Everybody"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(one.body)
			if err != nil {
				t.Fatal(err)
			}
			body, idem := string(raw), "hidden-"+strings.ReplaceAll(name, " ", "-")
			id := proposeAssistantBody(t, h, key, one.tool, idem, body)
			digest, page := waitingAssistantRow(t, h, reviewer, id)
			t.Logf("the approver reads: %s", page)
			if strings.Contains(page, one.hidden) {
				return
			}
			status, answer := approveAndRunAssistantBody(t, h, reviewer, key, one.tool, idem, body, id, digest)
			t.Errorf("the approver does not read %q; the approved call: %d %.200s", one.hidden, status, answer)
		})
	}
}

// The name beside an ID helps a reader and is no identity: for a member it is whatever the
// member typed, so it is cleaned, bounded and marked.
func TestANameOfOnesOwnChoiceDoesNotStandForAnotherPerson(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	for subject, name := range map[string]string{"alice": "Alice Admin", "mallory": "Mallory"} {
		if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{Subject: subject, DisplayName: name, Roles: []string{"operator"}}); err != nil {
			t.Fatal(err)
		}
	}
	mallory := seedScopedTokenSubject(t, h.store, h.tenant, "mallory", "owners:read", "owners:write", "access:read", "access:write", "capabilities:read")
	status, raw := doBearer(t, h.ts, http.MethodPut, "/api/v1/access/profile", mallory, "own-profile",
		map[string]string{"display_name": "Alice Admin <alice@example.com> · alice" + strings.Repeat("\u2003", 200), "email": "alice@example.com"})
	if status != http.StatusOK {
		t.Fatalf("own profile: %d %s", status, raw)
	}
	if status, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners", mallory, "owner", map[string]string{"kind": "team", "name": "Payments", "email": "p@example.test"}); status != http.StatusCreated {
		t.Fatalf("owner: %d %s", status, raw)
	}
	key, _ := makeAssistantKey(t, h, mallory, "chat", "owners:write", "access:read")
	id := proposeAssistantBody(t, h, key, "rest_create_owner", "chosen-name", `{"kind":"team","name":"Ledger","email":"l@example.test"}`)
	_, page := waitingAssistantRow(t, h, reviewer, id)
	t.Logf("the approver reads: %s", page)
	if strings.Contains(page, `"Alice Admin <alice@example.com> · alice`) {
		t.Errorf("the chosen name stands alone beside the request: %s", page)
	}
	_, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/events?limit=200", reviewer, "", nil)
	var answer struct {
		Events []struct {
			Actor struct {
				Subject string `json:"subject"`
				Person  string `json:"subject_person"`
			} `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	for _, event := range answer.Events {
		if event.Actor.Subject != "mallory" || event.Actor.Person == "" {
			continue
		}
		name := event.Actor.Person
		if strings.Contains(name, "·") || strings.Contains(name, "\u2003") || utf8.RuneCountInString(name) > 220 ||
			!strings.HasSuffix(name, "(name set by this person)") {
			t.Errorf("what mallory did stands beside the name %q", name)
		}
	}
}

// The product seals the address of a webhook, because whoever knows it can post there. The
// request of an assistant for the same channel keeps the address in clear.
func TestAssistantRequestKeepsNoWebhookAddressInClear(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	maker := seedScopedTokenSubject(t, h.store, h.tenant, "maker", "*")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	key, _ := makeAssistantKey(t, h, maker, "chat", "notifications:read", "notifications:write")
	const token = "7c1fb9a0-1c55-4b0e-9a67-2f1f0a4c9b11" // #nosec G101 -- a made-up webhook key of this test (CWE-798)
	id := proposeAssistantBody(t, h, key, "rest_create_notification_channel", "webhook",
		`{"id":"webhook","channel_type":"webhook","endpoint_url":"https://notify.example.com/generic/`+token+`/oncall","enabled":true}`)
	_, page := waitingAssistantRow(t, h, reviewer, id)
	if strings.Contains(page, token) {
		t.Errorf("the approval shows the key of the webhook: %s", page)
	}
	kept := map[string]int{}
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if strings.Contains(string(e.Data), token) {
			kept[e.Type]++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Errorf("events that keep the key of the webhook in clear: %v", kept)
	}
}
