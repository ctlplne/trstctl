// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
)

// A provider's operator works in a customer's workspace under their own name, only with a role the
// customer allowed, never decides what stays with the customer, and is out the moment the
// customer ends the session.
func TestProviderWorkSessionInACustomerWorkspace(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("work-session-customer")
	var orch *orchestrator.Orchestrator
	granted := &switchableDelegations{set: fullyDelegated("op-1", customer)}
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, EnablePolicyGate: true,
		ProviderWorkGate: WorkGate(granted, nil),
		APIOptions: []api.Option{api.WithAuth(api.AuthConfig{
			Sessions: auth.NewSessionIssuer([]byte("work-session-test-signing-secret-32b"), time.Hour)})},
		ProviderHandlerFactory: func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
			orch = o
			return NewHandler(Config{
				License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink,
				Activity:      NewEventLogActivitySource(log),
				Authenticator: stubAuth{accept: templateOperatorCredential},
				Delegations:   granted,
				Work:          services,
			}), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	h := srv.Handler()
	if rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "work-customer",
		ProvisionRequest{Slug: "work-session-customer", Name: "Work Session Customer"}); rec.Code != http.StatusCreated {
		t.Fatalf("customer = %d %s", rec.Code, rec.Body.String())
	}
	if err := orch.RegisterTenant(events.ContextWithActor(ctx, events.Actor{Subject: "provider:op", Roles: []string{"provider:admin"}}),
		customer, "Work Session Customer", "work-registration"); err != nil {
		t.Fatal(err)
	}
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(raw)
	if _, err := st.CreateAPIToken(ctx, corestore.APITokenRecord{TenantID: customer, TokenHash: hash, Subject: "customer-admin", MintedBy: "customer-admin",
		Scopes: []string{"access:read", "provider-permissions:write"}}); err != nil {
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
	open := map[string]any{"role": "admin", "reason": "renew the web certificate", "minutes": 30}
	workPath := "/provider/v1/tenants/" + customer + "/work-sessions"
	if rec := templateRequest(t, h, http.MethodPost, workPath, "work-before-consent", open); rec.Code != http.StatusForbidden {
		t.Fatalf("a work session opened before the customer allowed a role: %d %s", rec.Code, rec.Body.String())
	}
	if rec := asCustomer(http.MethodPut, "/api/v1/tenant/provider-permissions", "allow-work", `{"work_roles":["admin"]}`); rec.Code != http.StatusOK {
		t.Fatalf("allow a role without a wildcard key = %d %s", rec.Code, rec.Body.String())
	}
	rec := templateRequest(t, h, http.MethodPost, workPath, "work-open", open)
	if rec.Code != http.StatusCreated {
		t.Fatalf("open = %d %s", rec.Code, rec.Body.String())
	}
	var work corestore.ProviderWork
	if err := json.Unmarshal(rec.Body.Bytes(), &work); err != nil {
		t.Fatal(err)
	}
	entered := templateRequest(t, h, http.MethodPost, workPath+"/"+work.ID+"/enter", "work-enter", nil)
	if entered.Code != http.StatusNoContent {
		t.Fatalf("enter = %d %s", entered.Code, entered.Body.String())
	}
	cookies := entered.Result().Cookies()
	asOperator := func(method, path, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
		for _, cookie := range cookies {
			req.AddCookie(cookie)
			if cookie.Name == "trstctl_csrf" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		req.Header.Set("Idempotency-Key", key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	me := asOperator(http.MethodGet, "/auth/me", "", "")
	for _, want := range []string{`"subject":"op@example.test (provider)"`, `"workspace":"Work Session Customer"`, `"expires_at"`} {
		if !strings.Contains(me.Body.String(), want) {
			t.Fatalf("/auth/me = %d %s, want %s", me.Code, me.Body.String(), want)
		}
	}
	if rec := asOperator(http.MethodPost, "/api/v1/owners", "work-owner", `{"kind":"team","name":"Web team","email":"web@example.test"}`); rec.Code != http.StatusCreated {
		t.Fatalf("work with the allowed role = %d %s", rec.Code, rec.Body.String())
	}
	// An enrollment token made in the session ends with it, and the session lists what was made.
	if rec := asCustomer(http.MethodGet, "/api/v1/tenant/provider-permissions", "", ""); !strings.Contains(rec.Body.String(), "Create an owner") &&
		!strings.Contains(rec.Body.String(), `"made"`) {
		t.Fatalf("the session does not list what was made in it: %s", rec.Body.String())
	}
	for name, attempt := range map[string][3]string{
		"a change set":               {http.MethodPost, "/api/v1/changes/apply", `{"members":[{"subject":"x@example.test","roles":["admin"]}]}`},
		"a secrets project's member": {http.MethodPut, "/api/v1/secrets/projects/payments/members/x@example.test", `{"role":"admin"}`},
		"a break-glass responder":    {http.MethodPut, "/api/v1/access/emergency/responders", `{"responders":["x@example.test"]}`},
		"an agent identity":          {http.MethodPut, "/api/v1/broker/agents/x", `{"subject":"x","method":"k8s_sat","scopes":["*"]}`},
		"an approval rule":           {http.MethodPut, "/api/v1/access/auto-approval-rules/r1", `{}`},
		"its own permissions":        {http.MethodPut, "/api/v1/tenant/provider-permissions", `{"work_roles":["admin"]}`},
		"the customer's members":     {http.MethodPut, "/api/v1/access/members/x@example.test", `{"roles":["admin"]}`},
		"a new access key":           {http.MethodPost, "/api/v1/access/api-tokens", `{"scopes":["*"]}`},
		"an access key of their own": {http.MethodPost, "/api/v1/access/own-api-keys", `{"scopes":["certs:read"]}`},
		"who may make keys":          {http.MethodPut, "/api/v1/access/personal-keys", `{"enabled":true}`},
		"an approval":                {http.MethodPost, "/api/v1/approval-requests/" + work.ID + "/approvals", `{"intent_digest":"x"}`},
	} {
		rec := asOperator(attempt[0], attempt[1], "work-refused-"+name, attempt[2])
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "work session cannot") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// What the provider plane itself writes into the customer's history names the person too.
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == customer && e.Type == AuditProviderWorkOpened && (e.Actor == nil || e.Actor.Subject != "op@example.test (provider)") {
			t.Errorf("the provider's own record names nobody: %+v", e.Actor)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// No route writes the sign-in's group mappings, so a work session has no way there.
	if rec := asOperator(http.MethodPut, "/api/v1/access/oidc-mapping", "work-mapping", `{}`); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("a route writes group mappings: %d %s", rec.Code, rec.Body.String())
	}
	named := 0
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == customer && e.Actor != nil && e.Actor.Subject == "op@example.test (provider)" {
			named++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if named < 2 {
		t.Fatalf("the customer's history names the operator in %d events, want the opening and the work", named)
	}
	view := asCustomer(http.MethodGet, "/api/v1/tenant/provider-permissions", "", "").Body.String()
	for _, want := range []string{`"path":"/api/v1/owners"`, `"role_choices"`, `"read_secrets"`} {
		if !strings.Contains(view, want) {
			t.Fatalf("the customer's view lacks %s: %s", want, view)
		}
	}
	held := granted.set
	granted.set = nil
	if rec := asOperator(http.MethodGet, "/api/v1/owners", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the session survived the operator's grant: %d %s", rec.Code, rec.Body.String())
	}
	granted.set = held
	if rec := asCustomer(http.MethodPost, "/api/v1/tenant/provider-work/"+work.ID+"/end", "end-work", ""); rec.Code != http.StatusOK {
		t.Fatalf("end = %d %s", rec.Code, rec.Body.String())
	}
	if rec := asOperator(http.MethodGet, "/api/v1/owners", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the session survived the customer's end: %d %s", rec.Code, rec.Body.String())
	}
	if rec := templateRequest(t, h, http.MethodPost, workPath+"/"+work.ID+"/enter", "work-again", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("an ended work session was entered: %d %s", rec.Code, rec.Body.String())
	}
}

// One action ends a leaver's grants, work session and host tokens in every customer, and leaves
// the customer's own tokens alone.
func TestProviderLeaverActionClosesEveryWayIn(t *testing.T) {
	providerLeaverClosesEveryWayIn(t, providerLicense(t, 10))
}

// A license that ran out does not keep an operator who left in the provider plane.
func TestProviderLeaverActionWorksAfterTheLicenseRanOut(t *testing.T) {
	providerLeaverClosesEveryWayIn(t, readOnlyConsentLicense(t))
}

// providerLeaverClosesEveryWayIn prepares under a current license and runs the leaver
// action under leaving.
func providerLeaverClosesEveryWayIn(t *testing.T, leaving *license.Manager) {
	t.Helper()
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("leaver-customer")
	var orch *orchestrator.Orchestrator
	var lapsed http.Handler
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, EnablePolicyGate: true,
		APIOptions: []api.Option{api.WithAuth(api.AuthConfig{Sessions: auth.NewSessionIssuer([]byte("work-session-test-signing-secret-32b"), time.Hour)})},
		ProviderHandlerFactory: func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
			orch = o
			config := Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Access: NewPGAccessStore(st),
				Authenticator: stubAuth{accept: templateOperatorCredential}, Delegations: NewPGDelegationSource(st), Work: services}
			current := NewHandler(config)
			config.License = leaving
			lapsed = NewHandler(config)
			return current, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	h := srv.Handler()
	system := events.ContextWithActor(ctx, events.Actor{Subject: "provider:op", Roles: []string{"provider:admin"}})
	if _, err := sink.Append(ctx, "admin-grant", EventDelegationGranted, customer, AuthorityEvent{
		Delegations: []DelegationMutation{{OperatorID: "op-1", CustomerID: customer, Operation: OpProvision, GrantedBy: "test"}},
		Audit:       AuditEvent{Type: EventDelegationGranted, TenantID: customer, At: time.Now().UTC()}, EffectiveAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "leaver-customer",
		ProvisionRequest{Slug: "leaver-customer", Name: "Leaver Customer"}); rec.Code != http.StatusCreated {
		t.Fatalf("customer = %d %s", rec.Code, rec.Body.String())
	}
	if err := orch.RegisterTenant(system, customer, "Leaver Customer", "leaver-registration"); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Append(ctx, "leaver-grant", EventDelegationGranted, customer, AuthorityEvent{
		Delegations: []DelegationMutation{{OperatorID: "omar", CustomerID: customer, Operation: OpRead, GrantedBy: "test"},
			{OperatorID: "omar", CustomerID: customer, Operation: OpWork, GrantedBy: "test"}},
		Audit: AuditEvent{Type: EventDelegationGranted, TenantID: customer, At: time.Now().UTC()}, EffectiveAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	mint := func(ctx context.Context, subject string) string {
		record, raw, err := orch.CreateAPIToken(ctx, customer, subject, []string{"owners:read"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		secret.Wipe(raw)
		return record.ID
	}
	host := orchestrator.WithHostMinter(events.ContextWithActor(ctx, events.Actor{Subject: eventspec.LocalTokenCreateActor}), "root", "msp-host")
	omarHost, piaHost, own := mint(host, "omar"), mint(host, "pia"), mint(system, "omar")
	rec := templateRequest(t, lapsed, http.MethodPost, "/provider/v1/operators/omar/leave", "omar-leaves", map[string]string{"reason": "left the company"})
	if rec.Code != http.StatusOK {
		t.Fatalf("leave = %d %s", rec.Code, rec.Body.String())
	}
	var out providerLeaveResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Customers) != 1 {
		t.Fatalf("result = %v %s", err, rec.Body.String())
	}
	left := out.Customers[0]
	if len(left.GrantsRevoked) != 2 || len(left.TokensRevoked) != 1 || left.TokensRevoked[0].ID != omarHost ||
		len(left.TokensKept) != 1 || left.TokensKept[0].ID != piaHost {
		t.Fatalf("result = %s (own token %s)", rec.Body.String(), own)
	}
	set, err := NewPGDelegationSource(st).Delegations(ctx)
	if err != nil || set.DelegatedAny(Operator{ID: "omar"}, customer) {
		t.Fatalf("the leaver still holds a grant: %v", err)
	}
	identity, err := NewPGAccessStore(st).ResolveOperatorByExternalID(ctx, "omar")
	if err != nil || identity.Active {
		t.Fatalf("the leaver can still sign in: %+v %v", identity, err)
	}
	if token, err := st.GetAPIToken(ctx, customer, own); err != nil || token.RevokedAt != nil {
		t.Fatalf("the customer's own token was touched: %v", err)
	}
}

// switchableDelegations is a grant table that a test can empty.
type switchableDelegations struct{ set StaticDelegations }

func (s *switchableDelegations) Delegations(ctx context.Context) (*DelegationSet, error) {
	return s.set.Delegations(ctx)
}
