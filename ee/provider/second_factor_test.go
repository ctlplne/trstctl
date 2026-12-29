// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
)

// passwordOnly signs an operator in as an identity provider does that saw only a password.
type passwordOnly struct{ mfa bool }

func (p *passwordOnly) AuthenticateOperator(r *http.Request) (Operator, bool) {
	return Operator{ID: "op-1", Email: "op@example.test", Role: OperatorAdmin, MFA: p.mfa}, r.Header.Get("Authorization") != ""
}

// Every route of the Provider plane refuses an operator who signed in without a second factor,
// whatever their role and grants. Signing out stays possible.
func TestEveryProviderRouteNeedsTheSecondFactor(t *testing.T) {
	who := &passwordOnly{}
	h := NewHandler(Config{License: providerLicense(t, 10), Store: NewMemStore(), Authenticator: who,
		Delegations: fullyDelegated("op-1", "x")})
	walked := 0
	for _, route := range providerOperations {
		if route.public || route.saml || route.scim || route.path == "/provider/v1/auth/logout" || route.path == "/provider/v1/auth/session" {
			continue
		}
		walked++
		path := route.path
		for start := strings.Index(path, "{"); start >= 0; start = strings.Index(path, "{") {
			path = path[:start] + "x" + path[start+strings.Index(path[start:], "}")+1:]
		}
		req := httptest.NewRequest(route.method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer password-only")
		req.Header.Set("Idempotency-Key", "second-factor")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s without a second factor = %d %s, want 403", route.method, route.path, rec.Code, rec.Body.String())
		}
	}
	// Entering a work session sets cookies and so has its own way in.
	req := httptest.NewRequest(http.MethodPost, "/provider/v1/tenants/x/work-sessions/y/enter", nil)
	req.Header.Set("Authorization", "Bearer password-only")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || walked < 30 {
		t.Errorf("entering a work session = %d, want 403; %d routes walked", rec.Code, walked)
	}
}

// The customer's workspace is the widest right of the provider, so the weakest sign-in opens no
// work session and enters none, not even by repeating a request that a strong one made.
func TestAPasswordSignInOpensNoWorkSession(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("second-factor-customer")
	var orch *orchestrator.Orchestrator
	who := &passwordOnly{mfa: true}
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, EnablePolicyGate: true,
		ProviderWorkGate: WorkGate(fullyDelegated("op-1", customer), nil),
		APIOptions: []api.Option{api.WithAuth(api.AuthConfig{
			Sessions: auth.NewSessionIssuer([]byte("work-session-test-signing-secret-32b"), time.Hour)})},
		ProviderHandlerFactory: func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
			orch = o
			return NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink,
				Activity: NewEventLogActivitySource(log), Authenticator: who,
				Delegations: fullyDelegated("op-1", customer), Work: services,
				Idempotency: orchestrator.NewIdempotency(st)}), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	h := srv.Handler()
	system := events.ContextWithActor(ctx, events.Actor{Subject: "provider:op", Roles: []string{"provider:admin"}})
	if rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "second-factor-provision",
		ProvisionRequest{Slug: "second-factor-customer", Name: "Second Factor"}); rec.Code != http.StatusCreated {
		t.Fatalf("customer = %d %s", rec.Code, rec.Body.String())
	}
	if err := orch.RegisterTenant(system, customer, "Second Factor", "second-factor-registration"); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.SetProviderPermissions(system, customer, orchestrator.ProviderPermissionsChange{WorkRoles: []string{"admin"}}, "customer-admin", false); err != nil {
		t.Fatal(err)
	}
	workPath := "/provider/v1/tenants/" + customer + "/work-sessions"
	body := map[string]any{"role": "admin", "reason": "renew", "minutes": 480}
	rec := templateRequest(t, h, http.MethodPost, workPath, "second-factor-open", body)
	var work corestore.ProviderWork
	if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &work) != nil {
		t.Fatalf("open with a second factor = %d %s", rec.Code, rec.Body.String())
	}
	who.mfa = false
	for name, call := range map[string][2]string{
		"open":   {workPath, "second-factor-again"},
		"replay": {workPath, "second-factor-open"},
		"enter":  {workPath + "/" + work.ID + "/enter", "second-factor-enter"},
	} {
		if rec := templateRequest(t, h, http.MethodPost, call[0], call[1], body); rec.Code != http.StatusForbidden || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s with a password only = %d %s", name, rec.Code, rec.Body.String())
		}
	}
}
