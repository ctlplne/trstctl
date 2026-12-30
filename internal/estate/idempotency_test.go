// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantseal"
)

// An access key is part of the registration command, even though no replay
// receipt, approval or audit entry may contain it.
func TestEstateRequestBindings(t *testing.T) {
	w := newWorld(t)
	s, ctx := w.center, t.Context()
	orch := orchestrator.NewOrchestrator(s.Log, s.Store, nil)
	scheduleOK(t, orch.RegisterTenant(ctx, center, "Center", "register-center"))
	key, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "deployment.kek"))
	scheduleOK(t, err)
	t.Cleanup(key.Destroy)
	wrappers, err := tenantseal.NewLocalWrapperRegistry(nil)
	scheduleOK(t, err)
	s.Crypto, err = tenantseal.NewAccess(s.Store, key, wrappers)
	scheduleOK(t, err)
	caller := authz.Principal{TenantID: center, Subject: "manager", Grants: []authz.Grant{{
		Role:  authz.Role{Name: "custom", Permissions: []authz.Permission{authz.EstateManage, authz.RiskRead, authz.DiscoveryRead}},
		Scope: authz.Scope{TenantID: center},
	}}}
	handler := api.New(s.Store, orchestrator.NewIdempotency(s.Store), orch, api.WithEstate(s),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return caller, nil }))
	exposed := func(raw []byte) bool {
		return bytes.Contains(raw, []byte("fixture-credential-"))
	}
	check := func(method, path, key string, body, changed any, want int) []byte {
		t.Helper()
		send := func(payload any, status int) []byte {
			t.Helper()
			raw, err := json.Marshal(payload)
			scheduleOK(t, err)
			defer secret.Wipe(raw)
			req := httptest.NewRequest(method, "/api/v1/estate/"+path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", key)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if out.Code != status || exposed(out.Body.Bytes()) {
				t.Fatalf("unsafe or unexpected response for %s, got %d, want %d", path, out.Code, status)
			}
			return out.Body.Bytes()
		}
		first := send(body, want)
		if !bytes.Equal(first, send(body, want)) {
			t.Fatalf("replay changed %s", path)
		}
		if !bytes.Contains(send(changed, http.StatusConflict), []byte("Idempotency-Key")) {
			t.Fatalf("wrong conflict for %s", path)
		}
		return first
	}

	share := ShareRequest{Center: "hq", Reader: "east-reader", Data: []string{DataInventory}, ExpiresAt: w.clock.Add(24 * time.Hour)}
	other := share
	other.Reader = "another-reader"
	var agreement Share
	scheduleOK(t, json.Unmarshal(check(http.MethodPost, "shares", "agreement", share, other, http.StatusCreated), &agreement))
	if agreement.Card == nil {
		t.Fatal("missing card")
	}
	registration := struct {
		RegisterRequest
		Token json.RawMessage `json:"token"`
	}{RegisterRequest: RegisterRequest{Name: "site", BusinessUnit: "east", Card: *agreement.Card, Fingerprint: agreement.Card.Fingerprint,
		URL: "https://example.invalid", IntervalMinutes: 5}, Token: json.RawMessage(`"fixture-credential-one"`)}
	defer secret.Wipe(registration.Token)
	replacement := registration
	replacement.Token = json.RawMessage(`"fixture-credential-two"`)
	defer secret.Wipe(replacement.Token)
	check(http.MethodPost, "installations", "register", registration, replacement, http.StatusCreated)
	grant := ViewerGrant{Subject: "observer", BusinessUnits: []string{"east"}}
	check(http.MethodPut, "viewers", "grant", grant, ViewerGrant{Subject: "observer"}, http.StatusOK)
	units, err := s.UnitsOf(ctx, center, grant.Subject)
	scheduleOK(t, err)
	if len(units) != 1 || units[0] != "east" {
		t.Fatal("reused key changed the reader's units")
	}

	// Old handlers decoded before claiming the key. Replay their real
	// authenticated route-only binding, including an unknown-length upload.
	old := api.New(s.Store, orchestrator.NewIdempotency(s.Store), orch, api.WithEstate(legacyViewer{}),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return caller, nil }))
	body, err := json.Marshal(grant)
	scheduleOK(t, err)
	send := func(h http.Handler, data io.Reader, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/api/v1/estate/viewers", data)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "legacy-grant")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != want || (want >= 400 && bytes.Contains(out.Body.Bytes(), []byte("legacy-receipt"))) {
			t.Errorf("legacy key returned %d, want %d without old data", out.Code, want)
		}
	}
	send(old, bytes.NewReader(body), http.StatusOK)
	send(handler, bytes.NewReader(body), http.StatusConflict)
	send(handler, nil, http.StatusBadRequest)
	send(handler, io.NopCloser(bytes.NewReader(nil)), http.StatusBadRequest)

	var binding, result []byte
	scheduleOK(t, s.Store.WithTenant(ctx, center, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT request_binding, result FROM idempotency_keys
            WHERE tenant_id=$1 AND key=$2 AND status='completed'`, center, "register").Scan(&binding, &result)
	}))
	defer secret.Wipe(result)
	if len(binding) != 64 || exposed(binding) || exposed(result) {
		t.Fatal("invalid or sensitive registration receipt")
	}
	scheduleOK(t, s.Log.Replay(ctx, 0, func(event events.Event) error {
		if exposed(event.Data) {
			return errors.New("credential present in estate event")
		}
		return nil
	}))
}

// legacyViewer recreates the old decode-before-bind order in the same recorder.
type legacyViewer struct{}

func (legacyViewer) ServeEstate(a *api.API, _ string, w http.ResponseWriter, r *http.Request) {
	var grant ViewerGrant
	if err := api.DecodeJSONStrict(r, &grant); err != nil {
		a.WriteError(w, err)
		return
	}
	a.Mutate(w, r, r.Header.Get("Idempotency-Key"), func(context.Context, string) (int, any, error) {
		return http.StatusOK, ViewerGrant{Subject: "legacy-receipt"}, nil
	})
}

// Exercise the same route as a site operator with a scoped access key.
// Reading inventory requires two permissions even if the operator chooses no optional parts.
func TestEstateShareReadPermissions(t *testing.T) {
	w := newWorld(t)
	s, ctx := w.center, t.Context()
	orch := orchestrator.NewOrchestrator(s.Log, s.Store, nil)
	scheduleOK(t, orch.RegisterTenant(ctx, center, "Center", "register-center"))
	var grants []authz.Permission
	handler := api.New(s.Store, orchestrator.NewIdempotency(s.Store), orch, api.WithEstate(s),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
			return authz.Principal{TenantID: center, Subject: "operator", Grants: []authz.Grant{{
				Role: authz.Role{Name: "custom", Permissions: grants}, Scope: authz.Scope{TenantID: center},
			}}}, nil
		}))
	post := func(key string, parts []string, missing ...authz.Permission) {
		t.Helper()
		raw, err := json.Marshal(ShareRequest{Center: "hq", Reader: "reader", Data: parts, ExpiresAt: w.clock.Add(time.Hour)})
		scheduleOK(t, err)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/estate/shares", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, r)
		if out.Code != http.StatusForbidden {
			t.Errorf("%s got %d, want forbidden", key, out.Code)
		}
		for _, perm := range missing {
			if bytes.Count(out.Body.Bytes(), []byte(perm)) != 1 {
				t.Errorf("%s should identify %s once in %s", key, perm, out.Body)
			}
		}
		for _, perm := range grants {
			if bytes.Contains(out.Body.Bytes(), []byte(perm)) {
				t.Errorf("%s reports a granted permission %s", key, perm)
			}
		}
	}
	grants = []authz.Permission{authz.EstateManage}
	post("missing-inventory", nil, authz.RiskRead, authz.DiscoveryRead)
	post("missing-all", everyPart, authz.RiskRead, authz.DiscoveryRead, authz.CertsRead, authz.OwnersRead)
	grants = append(grants, authz.RiskRead)
	post("missing-discovery", nil, authz.DiscoveryRead)
	grants = append(grants, authz.DiscoveryRead, authz.CertsRead)
	post("missing-owners", everyPart, authz.OwnersRead)
	shares, err := s.Shares(ctx, center)
	scheduleOK(t, err)
	if len(shares) > 0 {
		t.Fatal("a denied request recorded an agreement")
	}
}
