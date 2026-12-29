// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
)

// An emergency request that waits for the customer's consent is sent by the workspace's channels,
// and the end of the access is written into the customer's history once and shown to them.
func TestEmergencyRequestIsNoticedAndItsEndRecorded(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("emergency-notice-customer")
	var orch *orchestrator.Orchestrator
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, EnablePolicyGate: true,
		ProviderHandlerFactory: func(o *orchestrator.Orchestrator, _ api.ProviderTenantServices) (http.Handler, error) {
			orch = o
			return NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Notices: o,
				TenantConsent: NewPGStore(st), Authenticator: stubAuth{accept: templateOperatorCredential},
				Delegations: fullyDelegated("op-1", customer)}), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	h := srv.Handler()
	if rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "notice-customer",
		ProvisionRequest{Slug: "emergency-notice-customer", Name: "Emergency Notice"}); rec.Code != http.StatusCreated {
		t.Fatalf("customer = %d %s", rec.Code, rec.Body.String())
	}
	if err := orch.RegisterTenant(events.ContextWithActor(ctx, events.Actor{Subject: "provider:op", Roles: []string{"provider:admin"}}),
		customer, "Emergency Notice", "notice-registration"); err != nil {
		t.Fatal(err)
	}
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(raw)
	if _, err := st.CreateAPIToken(ctx, corestore.APITokenRecord{TenantID: customer, TokenHash: hash, Subject: "customer-admin", MintedBy: "customer-admin",
		Scopes: []string{"access:read", "access:write"}}); err != nil {
		t.Fatal(err)
	}
	asCustomer := func(method, path, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+string(raw))
		req.Header.Set("Idempotency-Key", key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := asCustomer(http.MethodPut, "/api/v1/provider-access/policy", "require-consent",
		`{"require_tenant_consent":true,"approvals":1}`); rec.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body.String())
	}
	rec := templateRequest(t, h, http.MethodPost, "/provider/v1/breakglass", "emergency",
		map[string]any{"tenant_id": customer, "reason": "the site is down", "ttl": "15m"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("request = %d %s", rec.Code, rec.Body.String())
	}
	var notices int
	var payload string
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), COALESCE(max(convert_from(payload,'UTF8')),'') FROM outbox
			WHERE tenant_id=$1 AND idempotency_key LIKE 'provider:emergency-request:%'`, customer).Scan(&notices, &payload)
	}); err != nil {
		t.Fatal(err)
	}
	if notices != 1 || !strings.Contains(payload, "waits for your consent") || !strings.Contains(payload, "the site is down") {
		t.Fatalf("notices = %d %s", notices, payload)
	}
	recorder := &AccessEndRecorder{Store: NewPGStore(st), Mutations: sink, Clock: func() time.Time { return time.Now().Add(time.Hour) }}
	for range 2 {
		if err := recorder.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ended := 0
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == customer && e.Type == AuditBreakGlassEnded {
			ended++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ended != 1 {
		t.Fatalf("the end is recorded %d times", ended)
	}
	view := asCustomer(http.MethodGet, "/api/v1/tenant/provider-permissions", "", "")
	if !strings.Contains(view.Body.String(), `"action":"emergency_access_ended"`) {
		t.Fatalf("the customer does not see the end: %d %s", view.Code, view.Body.String())
	}
}
