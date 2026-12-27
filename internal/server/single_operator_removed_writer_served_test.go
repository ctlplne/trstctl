// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"regexp"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// Alice administers a secrets project and Bob writes in its restricted environment, so a change
// there needs both of them. Taking Bob out of the project, or out of that environment, does not
// make Alice the only one who can decide: for thirty days he goes on counting for her.
func TestServedProjectAdministratorCannotRemoveTheOtherWriterAndApproveAlone(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
	})
	const alice, bob = "alice@example.test", "bob@example.test"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "admin@example.test", "*")
	aliceToken := seedScopedTokenSubject(t, h.store, h.tenant, alice, "secrets:read", "secrets:write")
	call := func(token, method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	for _, person := range []string{alice, bob} {
		call(admin, http.MethodPut, "/api/v1/access/members/"+person, "sr-project-"+person,
			map[string]any{"display_name": person, "email": person, "roles": []string{"secrets-developer"}, "source": "manual"}, http.StatusOK)
	}
	const project = "/api/v1/secrets/projects/pay"
	call(admin, http.MethodPost, "/api/v1/secrets/projects", "sr-project-project", map[string]any{"slug": "pay", "admins": []string{alice},
		"environments": []any{map[string]any{"slug": "prod", "restricted": true}}}, http.StatusCreated)
	asBob := map[string]any{"role": "developer", "environments": []string{"prod"}}
	call(aliceToken, http.MethodPut, project+"/members/"+bob, "sr-project-bob", asBob, http.StatusOK)
	call(aliceToken, http.MethodPost, "/api/v1/secrets/store", "sr-project-create", map[string]any{"name": "pay/prod/db", "value": "v1"}, http.StatusCreated)
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, "admin@example.test"); err != nil {
		t.Fatal(err)
	}

	change := func() (int, []byte) {
		return secretsReqKey(t, h, http.MethodPut, "/api/v1/secrets/store/pay/prod/db", aliceToken, "sr-project-change", map[string]any{"value": "v2"})
	}
	status, raw := change()
	request := regexp.MustCompile(`request_id=([0-9a-f-]{36}) intent_digest=(sha256:[0-9a-f]{64})`).FindStringSubmatch(string(raw))
	if status != http.StatusForbidden || request == nil {
		t.Fatalf("setup: the change of a production secret: %d %s, want the demand for a second person", status, raw)
	}
	approve := func(key string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+request[1]+"/approvals", aliceToken, key,
			map[string]any{"intent_digest": request[2], "reason": "fine", "single_operator": true})
	}
	if status, raw = approve("sr-project-first"); status != http.StatusForbidden {
		t.Fatalf("setup: Alice approves her own change beside Bob: %d %s", status, raw)
	}
	t.Logf("while Bob writes there, Alice may not approve her own change: %d %s", status, raw)

	refused := func(how, key string) {
		t.Helper()
		if status, raw := approve(key); status != http.StatusForbidden {
			t.Errorf("after Alice %s, she approves her own change: %d %s", how, status, raw)
		}
	}
	call(aliceToken, http.MethodPut, project+"/members/"+bob, "sr-project-viewer", map[string]any{"role": "viewer"}, http.StatusOK)
	refused("made Bob a viewer", "sr-project-second")
	call(aliceToken, http.MethodDelete, project+"/members/"+bob, "sr-project-out", nil, http.StatusOK)
	refused("removed Bob", "sr-project-third")
}
