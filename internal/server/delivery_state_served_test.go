// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/notify"
)

type deliveryStateFixture struct {
	h     *servedHarness
	token string
	owner string
}

func newDeliveryStateFixture(t *testing.T, registry *connector.Registry) deliveryStateFixture {
	t.Helper()
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.ConnectorRegistry = registry })
	f := deliveryStateFixture{h: h, token: seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "identities:write",
		"certs:read", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "secrets:read", "audit:read", "graph:read")}
	f.owner = f.id(t, f.call(t, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "delivery-owner"}, http.StatusCreated))
	return f
}

func (f deliveryStateFixture) call(t *testing.T, method, path string, in any, want int) []byte {
	t.Helper()
	status, body := secretsReq(t, f.h, method, path, f.token, in)
	if status != want {
		t.Fatalf("%s %s = %d %s", method, path, status, body)
	}
	return body
}

func (f deliveryStateFixture) id(t *testing.T, raw []byte) string {
	t.Helper()
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &created); err != nil || created.ID == "" {
		t.Fatalf("decode id: %v %s", err, raw)
	}
	return created.ID
}

func (f deliveryStateFixture) state(t *testing.T, identityID string) (status, inventory string) {
	t.Helper()
	var view struct {
		Status         string `json:"status"`
		InventoryState string `json:"inventory_state"`
	}
	if err := json.Unmarshal(f.call(t, http.MethodGet, "/api/v1/identities/"+identityID, nil, http.StatusOK), &view); err != nil {
		t.Fatal(err)
	}
	return view.Status, view.InventoryState
}

func (f deliveryStateFixture) counts(t *testing.T) (home, plan int) {
	t.Helper()
	var attention struct {
		DeliveriesFailed int `json:"deliveries_failed"`
	}
	var automation struct {
		Summary struct {
			DeliveriesFailed int `json:"deliveries_failed"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(f.call(t, http.MethodGet, "/api/v1/home/attention", nil, http.StatusOK), &attention); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(f.call(t, http.MethodGet, "/api/v1/lifecycle/automation-plan", nil, http.StatusOK), &automation); err != nil {
		t.Fatal(err)
	}
	return attention.DeliveriesFailed, automation.Summary.DeliveriesFailed
}

func (f deliveryStateFixture) retryDeliveries(t *testing.T) {
	t.Helper()
	if _, err := f.h.store.SystemPool().Exec(t.Context(),
		`UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE tenant_id = $1 AND destination = 'connector.deploy' AND status = 'pending'`,
		f.h.tenant); err != nil {
		t.Fatal(err)
	}
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Every connector of the catalog gets a target that refuses. None of them may
// read as deployed or installed.
func TestServedRefusedDeliveryNeverReadsDeployedForAnyConnector(t *testing.T) {
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	var names []string
	var catalog struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	for _, family := range connector.SupportMatrix() {
		names = append(names, family.Family)
	}
	for _, name := range []string{"nginx", "apache", "caddy", "iis", "haproxy", "postfix", "traefik", "java-keystore",
		"postgresql", "mysql", "rabbitmq", "elasticsearch", "tomcat", "files", "envoy", "k8s_secret", "azure-keyvault"} {
		names = append(names, name)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			registry.RegisterWithReplaySafety(&connectorReplayProbe{name: name, deploy: func(int) error {
				return errors.New("the target refused the certificate")
			}}, connector.ReplaySafetyReconciled)
		}
	}
	f := newDeliveryStateFixture(t, registry)
	if err := json.Unmarshal(f.call(t, http.MethodGet, "/api/v1/connectors/catalog?limit=100", nil, http.StatusOK), &catalog); err != nil || len(catalog.Items) == 0 {
		t.Fatalf("catalog: %v %+v", err, catalog)
	}
	ids := map[string]string{}
	for _, item := range catalog.Items {
		if !seen[item.Name] {
			t.Fatalf("catalog connector %q has no refusing double in this test", item.Name)
		}
		id := f.id(t, f.call(t, http.MethodPost, "/api/v1/identities", map[string]any{"kind": "x509_certificate",
			"name": item.Name + ".refused.test", "owner_id": f.owner, "attributes": map[string]any{"connector": item.Name, "target": "refusing"}}, http.StatusCreated))
		ids[item.Name] = id
		f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/transitions", map[string]any{"to": "issued", "reason": "walk"}, http.StatusOK)
	}
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	failed := 0
	for name, id := range ids {
		status, inventory := f.state(t, id)
		if status != "issued" || (inventory != "delivery_failed" && inventory != "delivering") {
			t.Errorf("%s: status %q inventory %q after a refused delivery", name, status, inventory)
		}
		if inventory == "delivery_failed" {
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("no connector recorded a refused delivery")
	}
	home, plan := f.counts(t)
	if home != failed || plan != failed {
		t.Fatalf("home counts %d and the plan %d failed deliveries, the list shows %d", home, plan, failed)
	}
}

// A first delivery and a renewal both follow their receipts: refused, then taken.
func TestServedIdentityStateFollowsTheDeliveryReceipt(t *testing.T) {
	refuse := true
	probe := &connectorReplayProbe{name: "azure-keyvault", deploy: func(int) error {
		if refuse {
			return errors.New("the vault refused the import")
		}
		return nil
	}}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	registry.RegisterWithReplaySafety(probe, connector.ReplaySafetyReconciled)
	f := newDeliveryStateFixture(t, registry)
	target := f.id(t, f.call(t, http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": "web-prod", "connector": "azure-keyvault",
		"config": map[string]any{"endpoint": "https://storefront.vault.azure.net", "bearer_token_ref": "secret://connectors/akv/state"}}, http.StatusCreated))
	id := f.id(t, f.call(t, http.MethodPost, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "state.served.test", "owner_id": f.owner}, http.StatusCreated))
	f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/connector-target", map[string]any{"target_id": target}, http.StatusOK)
	f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/transitions", map[string]any{"to": "issued", "reason": "state"}, http.StatusOK)

	check := func(wantStatus, wantInventory string, wantFailed int) {
		t.Helper()
		status, inventory := f.state(t, id)
		if status != wantStatus || inventory != wantInventory {
			t.Fatalf("identity reads status %q inventory %q, want %q %q", status, inventory, wantStatus, wantInventory)
		}
		if home, plan := f.counts(t); home != wantFailed || plan != wantFailed {
			t.Fatalf("home %d and plan %d failed deliveries, want %d", home, plan, wantFailed)
		}
	}
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("issued", "delivery_failed", 1)
	// Nobody can mark it deployed by hand.
	f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/transitions", map[string]any{"to": "deployed", "reason": "by hand"}, http.StatusConflict)
	// One failure is one message. trstctl keeps trying this delivery, and the message says so.
	alerts := func() []string {
		t.Helper()
		rows, err := f.h.store.SystemPool().Query(t.Context(), `SELECT convert_from(payload, 'UTF8')::jsonb ->> 'detail' FROM outbox
			WHERE tenant_id = $1 AND destination = $2 AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $3 ORDER BY id`,
			f.h.tenant, notify.DestinationRenewalFailure, id)
		if err != nil {
			t.Fatal(err)
		}
		details, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return details
	}
	if got := alerts(); len(got) != 1 || !strings.Contains(got[0], "did not reach web-prod") || !strings.Contains(got[0], "tries again by itself") {
		t.Fatalf("messages about the first delivery: %q", got)
	}
	// Why it failed is answered from this identity's failed receipts, naming
	// the certificate.
	answer := string(f.call(t, http.MethodPost, "/api/v1/ai/rca",
		map[string]any{"subject": id, "question": "Why did the deployment of state.served.test fail?"}, http.StatusOK))
	for _, want := range []string{"state.served.test", "serial ", "azure-keyvault to", "web-prod", "failed"} {
		if !strings.Contains(answer, want) {
			t.Fatalf("the answer %s does not say %q", answer, want)
		}
	}
	if strings.Contains(answer, "tenant.registered") || strings.Contains(answer, "REDACTED") {
		t.Fatalf("the answer is the whole log or redacted: %s", answer)
	}
	// A renewal is the way on if the queued delivery never succeeds.
	preview := string(f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/transitions/preview",
		map[string]any{"to": "renewing", "reason": "deliver a new one"}, http.StatusOK))
	if !strings.Contains(preview, `"ready":true`) {
		t.Fatalf("a failed delivery cannot be renewed: %s", preview)
	}
	refuse = false
	f.retryDeliveries(t)
	check("deployed", "delivered", 0)

	refuse = true
	f.call(t, http.MethodPost, "/api/v1/identities/"+id+"/transitions", map[string]any{"to": "renewing", "reason": "renew"}, http.StatusOK)
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("renewal_failed", "delivery_failed", 0)
	if got := alerts(); len(got) != 2 || !strings.Contains(got[1], "did not reach web-prod (azure-keyvault)") || !strings.Contains(got[1], "keeps serving its current certificate") ||
		!strings.Contains(got[1], "tries again by itself") {
		t.Fatalf("messages after a renewal that did not arrive: %q", got)
	}
	refuse = false
	f.retryDeliveries(t)
	check("deployed", "delivered", 0)
}
