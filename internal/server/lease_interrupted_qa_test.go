// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// Exercise the real provider and the normal HTTP wait limit. A 504 is
// not a cancellation. The request must survive losing the browser and
// cleanup must still run when the requester never comes back.
func TestLeaseAfterInterruptedCreate(t *testing.T) {
	pg, stop := startPAMPostgres(t)
	defer stop()
	seedPAMPostgresTable(t, pg)
	ref := pamPostgresAdminFileRef(t, pg)
	root := pamPostgresCARoot(t, pg)
	var unavailable atomic.Bool
	unavailable.Store(true)
	var calls atomic.Int64
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableSecretsAPI = true
		resolver := integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
		cfg := config.DynamicSecretProviderConfig{
			TenantID: servedTestTenant, ID: "per-project", Type: "postgresql",
			AdminDSNRef: ref, DatabaseCAFileRoot: root, Database: "postgres", Schema: "public",
			UsernamePrefix: "trstctl", AllowedRoles: []string{"readonly"}, MaxTTL: "1h",
		}
		p := newConfiguredDynamicProvider(cfg, map[string]bool{"readonly": true}, time.Hour, resolver, nil).(*configuredDynamicProvider)
		open := p.open
		p.open = func(ctx context.Context) (requestDynamicBackend, func(), error) {
			calls.Add(1)
			if unavailable.Load() {
				return nil, func() {}, errors.New("simulated database outage")
			}
			return open(ctx)
		}
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {p}}
		d.DynamicLeaseWorkerInterval = 100 * time.Millisecond
	})
	startServedExternalCADispatcher(t, h)
	worker, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunDynamicLeaseWorker(worker) }()
	defer func() { cancel(); <-done }()
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "expiry-reader", "secrets:read", "secrets:write")
	const base = "/api/v1/secrets/leases"
	type receipt struct {
		ID      string    `json:"id"`
		Expires time.Time `json:"expires_at"`
	}
	post := func(path, key string, payload any, want int) receipt {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, path, issuer, key, payload)
		defer secret.Wipe(body)
		if status != want {
			t.Fatalf("lease operation %s returned HTTP %d", key, status)
		}
		var got receipt
		if err := json.Unmarshal(body, &got); err != nil || got.ID == "" || got.Expires.IsZero() {
			t.Fatalf("lease operation %s missing expiry", key)
		}
		return got
	}
	input := map[string]any{"provider": "per-project", "role": "readonly", "ttl_seconds": 300}
	// Leave a second grant entirely unattended after its timeout.
	type abandonedResult struct {
		status int
		id     string
	}
	lostReply := make(chan abandonedResult, 1)
	go func() {
		defer close(lostReply)
		status, b := secretsReqKey(t, h, http.MethodPost, base, issuer, "no-return", map[string]any{"provider": "per-project", "role": "readonly", "ttl_seconds": 65})
		defer secret.Wipe(b)
		var ack struct {
			LeaseID string `json:"lease_id"`
		}
		if json.Unmarshal(b, &ack) == nil {
			lostReply <- abandonedResult{status, ack.LeaseID}
		}
	}()
	start := time.Now()
	status, resp := secretsReqKey(t, h, http.MethodPost, base, issuer, "interrupted-issue", input)
	var reply struct {
		ID      string `json:"id"`
		LeaseID string `json:"lease_id"`
		Code    string `json:"code"`
		Detail  string `json:"detail"`
	}
	_ = json.Unmarshal(resp, &reply)
	secret.Wipe(resp)
	t.Logf("first status %d after %s, provider tries %d, retry guidance %t, visible lease id %t", status, time.Since(start), calls.Load(), strings.Contains(reply.Detail, "Idempotency-Key"), reply.ID != "" || reply.LeaseID != "")
	if status != http.StatusGatewayTimeout {
		t.Fatal("did not reach normal wait deadline")
	}
	ctx := t.Context()
	pending, err := h.store.GetDynamicSecretLeaseByIdempotencyKey(ctx, h.tenant, "interrupted-issue")
	if err != nil || pending.State != store.DynamicSecretLeasePending {
		t.Fatal("missing pending request")
	}
	if reply.Code != "lease_request_pending" || reply.LeaseID != pending.ID || !strings.Contains(reply.Detail, "Idempotency-Key") {
		t.Fatal("timeout lost the operator's recovery path")
	}
	status, body := secretsReqKey(t, h, http.MethodGet, base+"/"+reply.LeaseID, issuer, "", nil)
	var read struct {
		ID         string          `json:"id"`
		State      string          `json:"state"`
		Credential json.RawMessage `json:"credential"`
	}
	err = json.Unmarshal(body, &read)
	secret.Wipe(body)
	if err != nil || status != http.StatusOK || read.ID != pending.ID || read.State != "pending" || len(read.Credential) != 0 {
		t.Fatal("metadata lookup did not show the pending lease safely")
	}
	lost := <-lostReply
	if lost.status != http.StatusGatewayTimeout || lost.id == "" || lost.id == pending.ID {
		t.Fatal("unattended request did not time out independently")
	}
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "expiry-reader", "secrets:read")
	history := func(want string) {
		t.Helper()
		status, result := secretsReq(t, h, http.MethodGet, base, reader, nil)
		defer secret.Wipe(result)
		var page struct {
			Items []struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"items"`
		}
		if status != http.StatusOK || json.Unmarshal(result, &page) != nil {
			t.Fatalf("recovery history HTTP %d", status)
		}
		for _, item := range page.Items {
			if item.ID == pending.ID && item.State == want {
				return
			}
		}
		t.Fatalf("could not locate %s request after new login", want)
	}
	history("pending")
	unavailable.Store(false)
	limit := time.Now().Add(75 * time.Second)
	var issued store.DynamicSecretLease
	for time.Now().Before(limit) {
		issued, err = h.store.GetDynamicSecretLease(ctx, h.tenant, pending.ID)
		if err == nil && issued.State == store.DynamicSecretLeaseActive {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || issued.State != store.DynamicSecretLeaseActive || !pamPostgresRoleExists(t, pg, issued.BackendRef) {
		t.Fatal("no native role after recovery")
	}
	t.Logf("issued after %s without a fresh HTTP command, tries %d, deadline preserved %t", time.Since(start), calls.Load(), issued.ExpiresAt.Equal(pending.ExpiresAt))
	status, body = secretsReqKey(t, h, http.MethodGet, base+"/"+reply.LeaseID, issuer, "", nil)
	err = json.Unmarshal(body, &read)
	secret.Wipe(body)
	if err != nil || status != http.StatusOK || read.ID != pending.ID || read.State != "active" || len(read.Credential) != 0 {
		t.Fatal("metadata lookup did not show the recovered lease safely")
	}
	if !issued.ExpiresAt.Equal(pending.ExpiresAt) {
		t.Fatal("late delivery changed the deadline")
	}
	history("active")
	t.Log("the response lease ID resolved to pending and active metadata without returning the credential")
	n := calls.Load()
	again := post(base, "interrupted-issue", input, http.StatusCreated)
	if again.ID != issued.ID || n != calls.Load() {
		t.Fatal("request replay issued again")
	}
	t.Log("same key returned original lease and no new provider call")
	post(base+"/"+again.ID+"/revoke", "end-late-lease", nil, http.StatusOK)
	limit = time.Now().Add(10 * time.Second)
	for time.Now().Before(limit) && pamPostgresRoleExists(t, pg, issued.BackendRef) {
		time.Sleep(50 * time.Millisecond)
	}
	if pamPostgresRoleExists(t, pg, issued.BackendRef) {
		t.Fatal("role left after revocation")
	}
	t.Log("explicit revocation removed role")
	var abandoned store.DynamicSecretLease
	limit = time.Now().Add(25 * time.Second)
	for time.Now().Before(limit) {
		abandoned, err = h.store.GetDynamicSecretLease(ctx, h.tenant, lost.id)
		if err == nil && abandoned.State == store.DynamicSecretLeaseActive && pamPostgresRoleExists(t, pg, abandoned.BackendRef) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || abandoned.State != store.DynamicSecretLeaseActive || !pamPostgresRoleExists(t, pg, abandoned.BackendRef) {
		t.Fatal("unattended grant never became active")
	}
	if until := time.Until(abandoned.ExpiresAt); until > 65*time.Second || until <= 0 {
		t.Fatal("unexpected unattended expiry")
	} else {
		time.Sleep(until)
	}
	limit = time.Now().Add(12 * time.Second)
	for time.Now().Before(limit) {
		final, e := h.store.GetDynamicSecretLease(ctx, h.tenant, lost.id)
		if e == nil && final.RevocationStatus == store.DynamicSecretRevocationCompleted && !pamPostgresRoleExists(t, pg, abandoned.BackendRef) {
			t.Log("expiry worker removed the unattended role and confirmed cleanup")
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("unattended grant outlived cleanup")
}
