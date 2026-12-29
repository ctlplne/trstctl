// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/tenantnames"

	"trstctl.com/trstctl/internal/auth"
	corestore "trstctl.com/trstctl/internal/store"
)

// A provider permits and takes away a customer's DNS names while the product runs: two
// customers never hold overlapping names, a customer is never told who holds one, the
// customer asks for more from its own side, and both histories say who did what.
func TestProviderRecordsCustomerDNSNames(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	acme, birch := CustomerID("names-acme"), CustomerID("names-birch")
	names := NewDNSNames(st, sink, providerLicense(t, 10), nil, server.IssuingCAID())
	// Both customers have published their record for every name they may ask about.
	names.LookupTXT = publishedProofs(acme, birch)
	var orch *orchestrator.Orchestrator
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, RecordedNames: names,
		ProviderHandlerFactory: func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
			orch = o
			return NewHandler(Config{
				License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Names: names,
				Activity:      NewEventLogActivitySource(log),
				Authenticator: stubAuth{accept: templateOperatorCredential},
				Delegations:   fullyDelegated("op-1", acme, birch),
				Templates:     TemplateDeps{Store: NewPGStore(st), Baselines: services, RegisterTenant: o.RegisterTenant},
			}), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	h := srv.Handler()
	call := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		rec := templateRequest(t, h, method, path, key, body)
		if rec.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body.String(), want)
		}
		return rec.Body.Bytes()
	}
	for _, slug := range []string{"names-acme", "names-birch"} {
		call(http.MethodPost, "/provider/v1/tenants", "provision-"+slug, ProvisionRequest{Slug: slug, Name: slug}, http.StatusCreated)
		if err := orch.RegisterTenant(ctx, CustomerID(slug), slug, "register-"+slug); err != nil {
			t.Fatal(err)
		}
	}
	path := func(id string) string { return "/provider/v1/tenants/" + id + "/dns-names" }
	permit := func(id, name, key string, want int) []byte {
		t.Helper()
		return call(http.MethodPost, path(id), key, map[string]string{"name": name}, want)
	}
	permit(acme, "Acme.Example.Test.", "permit-acme", http.StatusOK)
	permit(acme, "nonsense", "permit-invalid", http.StatusBadRequest)
	// The same name, a name below it and a name above it are all taken.
	for _, name := range []string{"acme.example.test", "web.acme.example.test", "example.test"} {
		body := string(permit(birch, name, "birch-"+name, http.StatusConflict))
		if !strings.Contains(body, "dns_name_taken") || !strings.Contains(body, acme) {
			t.Fatalf("taken %s = %s", name, body)
		}
	}

	// The customer's own side: it lists its names, asks for one more and learns of a
	// conflict without learning whose it is.
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(raw)
	if _, err := st.CreateAPIToken(ctx, corestore.APITokenRecord{TenantID: birch, TokenHash: hash,
		Subject: "birch-admin", Scopes: []string{"certs:read", "provider-permissions:write"}}); err != nil {
		t.Fatal(err)
	}
	customer := func(method, path, key, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+string(raw))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body.String(), want)
		}
		return w.Body.String()
	}
	refused := customer(http.MethodPost, "/api/v1/tenant/dns-names/requests", "ask-taken", `{"name":"web.acme.example.test"}`, http.StatusConflict)
	if strings.Contains(refused, acme) || strings.Contains(refused, "names-acme") {
		t.Fatalf("a customer learned who holds a name: %s", refused)
	}
	customer(http.MethodPost, "/api/v1/tenant/dns-names/requests", "ask-birch", `{"name":"birch.example.test"}`, http.StatusCreated)
	var seen CustomerNames
	if err := json.Unmarshal(call(http.MethodGet, path(birch), "", nil, http.StatusOK), &seen); err != nil {
		t.Fatal(err)
	}
	if len(seen.Requested) != 1 || seen.Requested[0].Name != "birch.example.test" || len(seen.Names) != 0 {
		t.Fatalf("the provider does not see the request: %+v", seen)
	}
	permit(birch, "birch.example.test", "permit-birch", http.StatusOK)
	// Another replica reads the same names, without a restart.
	replica := tenantnames.Book{Records: NewDNSNames(st, nil, nil, nil, server.IssuingCAID())}
	allowed, err := replica.For(ctx, birch)
	if err != nil || !allowed.Allows("www.birch.example.test") || allowed.Allows("www.acme.example.test") {
		t.Fatalf("the other replica reads %+v, %v", allowed, err)
	}
	got := customer(http.MethodGet, "/api/v1/tenant/dns-names", "", "", http.StatusOK)
	if !strings.Contains(got, `"names":["birch.example.test"]`) || !strings.Contains(got, `"requested":[]`) {
		t.Fatalf("the customer's page = %s", got)
	}
	call(http.MethodDelete, path(birch)+"/birch.example.test", "withdraw-birch", nil, http.StatusOK)
	call(http.MethodDelete, path(birch)+"/never.example.test", "withdraw-unknown", nil, http.StatusNotFound)
	// A withdrawn name is free for another customer.
	permit(acme, "birch.example.test", "acme-takes", http.StatusOK)

	history := func(tenant string) []string {
		t.Helper()
		var out []string
		if err := log.Replay(ctx, 1, func(e events.Event) error {
			if e.TenantID == tenant {
				out = append(out, e.Type)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, want := range []string{EventDNSNamePermitted, EventDNSNameRequested, EventDNSNameWithdrawn} {
		if !slices.Contains(history(birch), want) {
			t.Errorf("the customer's history lacks %s: %v", want, history(birch))
		}
	}
	activity := string(call(http.MethodGet, "/provider/v1/activity", "", nil, http.StatusOK))
	if !strings.Contains(activity, EventDNSNamePermitted) || !strings.Contains(activity, EventDNSNameWithdrawn) {
		t.Errorf("the provider's history lacks the name changes: %s", activity)
	}
	// A rebuild from the history gives the same names.
	before, _, err := names.DNSNames(ctx, acme)
	if err != nil {
		t.Fatal(err)
	}
	projection := NewAuthorityProjection(st)
	if err := projection.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if empty, _, err := names.DNSNames(ctx, acme); err != nil || len(empty) != 0 {
		t.Fatalf("after reset: %v %v", empty, err)
	}
	if err := log.Replay(ctx, 1, func(e events.Event) error { return projection.Apply(ctx, e) }); err != nil {
		t.Fatal(err)
	}
	after, _, err := names.DNSNames(ctx, acme)
	if err != nil || !slices.Equal(before, after) || len(after) == 0 {
		t.Fatalf("rebuilt names = %v, want %v (%v)", after, before, err)
	}
}

// publishedProofs answers as a DNS in which each of tenants has published its record.
func publishedProofs(tenants ...string) func(context.Context, string) ([]string, error) {
	return func(_ context.Context, record string) ([]string, error) {
		name := strings.TrimPrefix(record, "_trstctl-domain.")
		var out []string
		for _, tenant := range tenants {
			_, value := proofRecord(tenant, name)
			out = append(out, value)
		}
		return out, nil
	}
}
