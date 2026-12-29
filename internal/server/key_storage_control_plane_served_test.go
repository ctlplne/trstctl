// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Where no network relay is enrolled, the control plane delivers itself. It
// refuses a key in hardware the same way, keeps what it read, and honors the
// permission for a key it cannot read.
func TestServedControlPlaneDeliveryNeverReplacesAKeyInHardware(t *testing.T) {
	ctx := t.Context()
	device := f5test.New("admin", "appliance-secret", f5Profile)
	t.Cleanup(device.Close)
	client := &http.Client{Timeout: 30 * time.Second}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(client) })
	registry.Register(f5.New(device.URL(), f5Profile, f5.WithBasicAuthBytes("admin", []byte("appliance-secret"))))
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) { d.DefaultProfile, d.ConnectorRegistry = "appliance-api", registry })
	registerServedTenant(t, h, "control plane delivery")
	spec, _ := json.Marshal(map[string]any{"name": "appliance-api", "max_validity": "720h", "allowed_protocols": []string{"api"}})
	if _, err := h.srv.orch.CreateProfile(ctx, h.tenant, "appliance-api", spec); err != nil {
		t.Fatal(err)
	}
	operator := events.ContextWithActor(ctx, events.Actor{Subject: "ops@example.test"})
	if _, err := h.srv.orch.SetControlPlaneKeygen(operator, h.tenant, projections.ControlPlaneKeygenSet{
		Enabled: true, Source: store.ControlPlaneKeygenSourceOperator, Reason: "appliances take control-plane keys", SetBy: "ops@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	token := seedScopedTokenSubject(t, h.store, h.tenant, "alex", "*")
	call := func(method, path string, body any, want int) string {
		t.Helper()
		code, raw := secretsReq(t, h, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, code, raw, want)
		}
		return string(raw)
	}
	var created struct {
		ID string `json:"id"`
	}
	raw := call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": "edge-vip", "connector": "f5", "enabled": true,
		"config": map[string]any{"endpoint": "https://f5.example.internal", "client_ssl_profile": f5Profile}}, http.StatusCreated)
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatal(err)
	}
	target, err := h.store.GetDeploymentTarget(ctx, h.tenant, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, string(store.OwnerTeam), "Edge Team", "edge@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "edge.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.BindIdentityDeploymentTarget(ctx, h.tenant, ident.ID, target); err != nil {
		t.Fatal(err)
	}
	transition := func(to string) {
		t.Helper()
		call(http.MethodPost, "/api/v1/identities/"+ident.ID+"/transitions", map[string]any{"to": to, "reason": "certificate work"}, http.StatusOK)
		for range 4 {
			if err := h.srv.Drain(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	deliveries := func() string {
		return call(http.MethodGet, "/api/v1/connectors/deliveries?limit=100", nil, http.StatusOK)
	}
	shown := func() string {
		return call(http.MethodGet, "/api/v1/connectors/targets/"+created.ID, nil, http.StatusOK)
	}
	bound := func() f5test.Chain { chain, _ := device.Profile(f5Profile); return chain }

	transition("issued")
	if bound().Key == "" {
		t.Fatalf("nothing was delivered: %s", deliveries())
	}
	device.SetKeyStorage(bound().Key, "fips", "")
	before, changes := device.Chains(f5Profile), len(device.Changes())
	transition("renewing")
	if !slices.Equal(device.Chains(f5Profile), before) || len(device.Changes()) != changes {
		t.Fatalf("the control plane changed the device: %v", device.Changes()[changes:])
	}
	if got := deliveries(); !strings.Contains(got, "nothing changed at the target") || !strings.Contains(got, "FIPS card") {
		t.Fatalf("delivery record = %s", got)
	}
	if got := shown(); !strings.Contains(got, `"storage":"hardware"`) {
		t.Fatalf("destination = %s", got)
	}
}
