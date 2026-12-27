// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A binding that issuance would refuse is refused by its preview, and creating
// it leaves no identity and no destination behind, however often it is tried.
func TestServedRefusedEndpointBindingChangesNothing(t *testing.T) {
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	registry.RegisterWithReplaySafety(&connectorReplayProbe{name: "azure-keyvault"}, connector.ReplaySafetyReconciled)
	f := newDeliveryStateFixture(t, registry)
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "ops@example.test"})
	if _, err := f.h.srv.orch.SetControlPlaneKeygen(operator, f.h.tenant, projections.ControlPlaneKeygenSet{
		Enabled: false, Source: store.ControlPlaneKeygenSourceOperator, Reason: "keys stay on hosts", SetBy: "ops@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"owner_id": f.owner, "identity_name": "refused.binding.test", "reason": "refused binding",
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
		"target": map[string]any{"name": "vault-shop", "connector": "azure-keyvault",
			"config": map[string]any{"endpoint": "https://storefront.vault.azure.net", "bearer_token_ref": "secret://connectors/akv/refused"}},
	}
	for _, step := range []string{"/api/v1/lifecycle/endpoint-bindings/preview", "/api/v1/lifecycle/endpoint-bindings", "/api/v1/lifecycle/endpoint-bindings"} {
		if !strings.HasSuffix(step, "preview") {
			request["preview_fingerprint"] = strings.Repeat("0", 64)
		}
		body := f.call(t, http.MethodPost, step, request, http.StatusConflict)
		if !strings.Contains(string(body), "control-plane key generation is off") {
			t.Fatalf("%s refused for another reason: %s", step, body)
		}
	}
	for _, path := range []string{"/api/v1/identities", "/api/v1/connectors/targets"} {
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(f.call(t, http.MethodGet, path, nil, http.StatusOK), &page); err != nil || len(page.Items) != 0 {
			t.Fatalf("%s holds %d item(s) after refused bindings (%v)", path, len(page.Items), err)
		}
	}
}
