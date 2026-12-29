// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// One person asks as the provider's operator and tries to approve under their own account of
// the organization: the same name, another spelling of it, or an account that holds the same
// mail address.
func TestServedWorkSessionAskerIsNoSecondPerson(t *testing.T) {
	h, _, call, _ := providerWorkspace(t)
	rights := []string{"issuers:write", "issuers:read"}
	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant,
		store.TenantMember{Subject: "8f1c-subject", Email: "op@msp.example", Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{"common_name": "Second name root", "max_path_len": 1, "ttl_seconds": 365 * 24 * 3600, "signature_algorithm": "ecdsa-p256"}
	code, body := call(http.MethodPost, "/api/v1/ca/ceremonies", "second-ceremony", map[string]any{"operation": "create_root", "threshold": 1, "spec": spec})
	var ceremony servedCACeremony
	if code != http.StatusCreated || json.Unmarshal(body, &ceremony) != nil {
		t.Fatalf("ceremony = %d %s", code, body)
	}
	for _, subject := range []string{"op@msp.example", "OP@msp.example", "8f1c-subject"} {
		member := seedServedAPIToken(t, t.Context(), h.store, h.tenant, subject, rights)
		code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremony.ID+"/approvals", member, "second-approve-"+subject, nil)
		if code != http.StatusConflict {
			t.Errorf("%s approves what op@msp.example (provider) asked = %d %.300s, want 409", subject, code, body)
		}
	}
	other := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "custodian@customer.example", rights)
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremony.ID+"/approvals", other, "second-approve-other", nil); code != http.StatusOK {
		t.Errorf("a second person approves = %d %.300s", code, body)
	}
}
