// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
)

// The lifecycle state says deployed once a delivery is queued, so an identity
// whose delivery failed read the same as one still waiting (RC-03). The
// inventory state now says the delivery failed, on the identity and in the list,
// until an attempt succeeds.
func TestServedIdentityReportsAFailedDelivery(t *testing.T) {
	probe := &connectorReplayProbe{name: "azure-keyvault", deploy: func(call int) error {
		if call == 1 {
			return errors.New("the vault refused the import")
		}
		return nil
	}}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	registry.RegisterWithReplaySafety(probe, connector.ReplaySafetyReconciled)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.ConnectorRegistry = registry })
	tok := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "identities:write",
		"certs:read", "certs:issue", "connectors:read", "connectors:write", "secrets:read")
	call := func(method, path string, in any, want int) []byte {
		t.Helper()
		status, body := secretsReq(t, h, method, path, tok, in)
		if status != want {
			t.Fatalf("%s %s = %d %s", method, path, status, body)
		}
		return body
	}
	id := func(raw []byte) string {
		t.Helper()
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &created); err != nil || created.ID == "" {
			t.Fatalf("decode id: %v %s", err, raw)
		}
		return created.ID
	}
	target := id(call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": "web-prod", "connector": "azure-keyvault",
		"config": map[string]any{"endpoint": "https://storefront.vault.azure.net", "bearer_token_ref": "secret://connectors/akv/rc03"}}, http.StatusCreated))
	owner := id(call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "rc03-owner"}, http.StatusCreated))
	identity := id(call(http.MethodPost, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "rc03.served.test", "owner_id": owner}, http.StatusCreated))
	call(http.MethodPost, "/api/v1/identities/"+identity+"/connector-target", map[string]any{"target_id": target}, http.StatusOK)
	call(http.MethodPost, "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "issued", "reason": "rc03"}, http.StatusOK)

	type view struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		InventoryState string `json:"inventory_state"`
	}
	check := func(want string) {
		t.Helper()
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		var one view
		if err := json.Unmarshal(call(http.MethodGet, "/api/v1/identities/"+identity, nil, http.StatusOK), &one); err != nil || one.InventoryState != want {
			t.Fatalf("identity reads %+v (%v), want inventory state %s", one, err, want)
		}
		var list struct{ Items []view }
		if err := json.Unmarshal(call(http.MethodGet, "/api/v1/identities?q=rc03.served.test", nil, http.StatusOK), &list); err != nil ||
			len(list.Items) != 1 || list.Items[0].InventoryState != want {
			t.Fatalf("the list reads %+v (%v), want inventory state %s", list.Items, err, want)
		}
		var application struct {
			InventoryState string `json:"inventory_state"`
		}
		if err := json.Unmarshal(call(http.MethodGet, "/api/v1/identities/"+identity+"/application", nil, http.StatusOK), &application); err != nil || application.InventoryState != want {
			t.Fatalf("the application view reads %+v (%v), want inventory state %s", application, err, want)
		}
	}
	check("delivery_failed")
	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE tenant_id = $1 AND destination = 'connector.deploy' AND status = 'pending'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	check("delivered")
}
