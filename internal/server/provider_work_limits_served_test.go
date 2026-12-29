// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/historycontinuity"
	"trstctl.com/trstctl/internal/store"
)

type workCall func(method, path, idem string, body any) (int, []byte)

// providerWorkspace is a customer that allows its provider the role "admin", the widest one,
// with one open work session of op@msp.example. It returns what the session sends and the
// access key of the customer's own administrator.
func providerWorkspace(t *testing.T, more ...func(*Deps)) (*servedHarness, store.ProviderWork, workCall, string) {
	t.Helper()
	key, err := jose.GenerateRSASigningKey("provider-work-limits")
	if err != nil {
		t.Fatal(err)
	}
	st := newServerTestStore(t)
	h := newServedHarnessWithOwnedStore(t, config.Protocols{}, []events.OpenOption{
		events.WithRequiredPrivacyEventPolicies(),
		events.WithHistoryRewriteCoordinator(store.NewHistoryRewriteCoordinator(st)),
		events.WithHistoryRewriteContinuityVerifier(historycontinuity.NewReceiptVerifier(key)),
	}, st, append([]func(*Deps){func(d *Deps) {
		withSecretsEnabled(t, nil)(d)
		d.AuditSigningKey = key
		d.APIOptions = append(d.APIOptions, api.WithAuth(api.AuthConfig{
			Sessions: auth.NewSessionIssuer([]byte("provider-work-signing-secret-32-by!"), time.Hour)}))
	}}, more...)...)
	registerServedTenant(t, h, "Customer")
	customer := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "boss@customer.example", []string{"*"})
	if code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/provider-permissions", customer, "work-allow",
		map[string]any{"work_roles": []string{"admin"}}); code != http.StatusOK {
		t.Fatalf("allow = %d %s", code, body)
	}
	work, call := enterProviderWorkspace(t, h, "op@msp.example")
	return h, work, call, customer
}

// enterProviderWorkspace opens a work session for an operator and signs a client into it.
func enterProviderWorkspace(t *testing.T, h *servedHarness, operator string) (store.ProviderWork, workCall) {
	t.Helper()
	return enterProviderWorkspaceFor(t, h, operator, 30)
}

func enterProviderWorkspaceFor(t *testing.T, h *servedHarness, operator string, minutes int) (store.ProviderWork, workCall) {
	t.Helper()
	work, err := h.srv.api.OpenProviderWork(t.Context(), h.tenant, api.ProviderWorkRequest{OperatorID: "op-1",
		Operator: operator, Role: "admin", Reason: "renew a certificate", Minutes: minutes})
	if err != nil {
		t.Fatal(err)
	}
	entered := httptest.NewRecorder()
	if err := h.srv.api.EnterProviderWork(entered, httptest.NewRequest(http.MethodPost, "/", nil), h.tenant, "op-1", work.ID); err != nil {
		t.Fatal(err)
	}
	cookies := entered.Result().Cookies()
	return work, func(method, path, idem string, body any) (int, []byte) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, h.ts.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
			if cookie.Name == "trstctl_csrf" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := readAllClose(resp)
		return resp.StatusCode, []byte(raw)
	}
}

// eraseAfterReview previews an erasure and asks for exactly what the preview showed.
func eraseAfterReview(t *testing.T, call workCall, subject, idem string) (int, []byte) {
	t.Helper()
	request := map[string]string{"subject": subject, "reason": "asked for by the person"}
	code, raw := call(http.MethodPost, "/api/v1/privacy/subject-erasures/preview", "", request)
	var review struct {
		RequestFingerprint string `json:"request_fingerprint"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &review) != nil {
		t.Fatalf("preview of an erasure = %d %s", code, raw)
	}
	request["reviewed_fingerprint"] = review.RequestFingerprint
	return call(http.MethodPost, "/api/v1/privacy/subject-erasures", idem, request)
}

// Neither a provider's work session nor a token of the deployment host erases a person of a
// customer that its own people hold: that offboards them and takes their name, or the
// operator's own, out of the customer's history.
func TestServedProviderErasesNobodyInACustomer(t *testing.T) {
	h, _, call, customer := providerWorkspace(t)
	if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		VALUES ($1, 'acme', 'Acme', 'active', now(), now())`, h.tenant); err != nil {
		t.Fatal(err)
	}
	for _, member := range []store.TenantMember{
		{Subject: "boss@customer.example", Email: "boss@customer.example", Roles: []string{"admin"}},
		{Subject: "jane@customer.example", Email: "jane@customer.example", Roles: []string{"operator"}},
	} {
		if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, member); err != nil {
			t.Fatal(err)
		}
	}
	if code, body := call(http.MethodPost, "/api/v1/owners", "erase-owner", map[string]any{"kind": "team", "name": "Web", "email": "web@customer.example"}); code != http.StatusCreated {
		t.Fatalf("the work of the session = %d %s", code, body)
	}
	named := func() (count int) {
		t.Helper()
		if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
			if e.TenantID == h.tenant && e.Actor != nil && strings.Contains(e.Actor.Subject, "op@msp.example") {
				count++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := named()
	hostToken, _ := mintHostToken(t, h, "pia@provider.test", "*")
	host := func(method, path, idem string, body any) (int, []byte) {
		return doBearer(t, h.ts, method, path, hostToken, idem, body)
	}
	for way, send := range map[string]workCall{"work session": call, "host token": host} {
		for _, subject := range []string{"jane@customer.example", "op@msp.example"} {
			if code, body := eraseAfterReview(t, send, subject, way+"-erase-"+subject); code != http.StatusForbidden {
				t.Errorf("a %s erases %s = %d %.300s, want 403", way, subject, code, body)
			}
		}
	}
	gone, err := h.store.MemberOffboardStatus(t.Context(), h.tenant, "jane@customer.example")
	if err != nil {
		t.Fatal(err)
	}
	if gone || named() < before {
		t.Errorf("jane offboarded = %v; events that name the operator: %d before, %d now", gone, before, named())
	}
	// It stays the customer's own decision, the operator's name included.
	own := func(method, path, idem string, body any) (int, []byte) {
		return doBearer(t, h.ts, method, path, customer, idem, body)
	}
	if code, body := eraseAfterReview(t, own, "jane@customer.example", "own-erase-jane"); code != http.StatusCreated {
		t.Errorf("the customer's administrator erases jane = %d %s", code, body)
	}
}
