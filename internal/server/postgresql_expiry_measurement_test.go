// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A renewable password must never outlast its current lease while waiting for
// a cleanup job. Read the exact role deadline from a separate TLS database.
func TestPostgresLeaseDeadlineMatchesRole(t *testing.T) {
	pg, stop := startPAMPostgres(t)
	defer stop()
	seedPAMPostgresTable(t, pg)
	ref := pamPostgresAdminFileRef(t, pg)
	root := pamPostgresCARoot(t, pg)
	var unavailableOnce atomic.Bool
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
			if unavailableOnce.CompareAndSwap(true, false) {
				return nil, func() {}, errors.New("simulated database outage")
			}
			return open(ctx)
		}
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {p}}
		d.DynamicLeaseWorkerInterval = 100 * time.Millisecond
	})
	startServedExternalCADispatcher(t, h)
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
	issued := post(base, "lease-initial", map[string]any{"provider": "per-project", "role": "readonly", "ttl_seconds": 900}, http.StatusCreated)
	var originalLimit time.Time
	var role string
	check := func(phase string, resp receipt) {
		t.Helper()
		record, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, issued.ID)
		if err != nil || record.BackendRef == "" || record.State != "active" {
			t.Fatal("missing active test role")
		}
		if resp.ID != issued.ID || !resp.Expires.Truncate(time.Second).Equal(record.ExpiresAt.Truncate(time.Second)) {
			t.Fatal("receipt differs from saved deadline")
		}
		if originalLimit.IsZero() {
			originalLimit, role = record.HardExpiresAt, record.BackendRef
			if originalLimit.Sub(record.ExpiresAt) != 45*time.Minute {
				t.Fatal("renewal ceiling collapsed to requested TTL")
			}
		}
		if !originalLimit.Equal(record.HardExpiresAt) || role != record.BackendRef {
			t.Fatal("a renewal changed the original ceiling or the role")
		}
		native := pamPostgresRoleValidUntil(t, pg, record.BackendRef)
		t.Logf("%s: requested lifetime %s, renewal ceiling %s, PostgreSQL differs from lease by %s", phase, record.ExpiresAt.Sub(record.IssuedAt), record.HardExpiresAt.Sub(record.IssuedAt), native.Sub(record.ExpiresAt))
		if !native.Equal(record.ExpiresAt) {
			t.Errorf("%s: PostgreSQL password deadline does not match the active lease", phase)
		}
	}
	check("issue", issued)
	payload := map[string]any{"extend_seconds": 300}
	unavailableOnce.Store(true)
	next := post(base+"/"+issued.ID+"/renew", "lease-extend", payload, http.StatusOK)
	if unavailableOnce.Load() {
		t.Fatal("renewal did not reach the database")
	}
	op, err := h.store.GetDynamicSecretOperationByIdempotencyKey(t.Context(), h.tenant, "lease-extend")
	if err != nil || op.Status != store.DynamicSecretOperationCompleted {
		t.Fatal("renewal did not complete its durable command")
	}
	command := store.PostgresRenewalCommand{TenantEpoch: op.TenantEpoch, OperationID: op.OperationID}
	attempt, err := h.store.GetOutboxAttemptByKey(t.Context(), h.tenant, store.PostgresRenewalDestination, command.Key())
	if err != nil || attempt.Attempts < 2 {
		t.Fatal("renewal did not recover through the outbox")
	}
	if next.Expires.Sub(issued.Expires) != 5*time.Minute {
		t.Fatal("unexpected extension")
	}
	check("renew", next)
	retry := post(base+"/"+issued.ID+"/renew", "lease-extend", payload, http.StatusOK)
	if !next.Expires.Equal(retry.Expires) {
		t.Fatal("extension repeated on retry")
	}
	check("retry", retry)
	renew := base + "/" + issued.ID + "/renew"
	second := post(renew, "lease-second", payload, http.StatusOK)
	if second.Expires.Sub(next.Expires) != 5*time.Minute {
		t.Fatal("second renewal did not extend the same lease")
	}
	check("second", second)
	original := post(renew, "lease-extend", payload, http.StatusOK)
	if !original.Expires.Equal(next.Expires) {
		t.Fatal("first renewal receipt changed")
	}
	check("old replay", second)
	status, response := secretsReqKey(t, h, http.MethodPost, renew, issuer, "lease-over-limit", map[string]any{"extend_seconds": 3600})
	secret.Wipe(response)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("renewal past the original ceiling returned HTTP %d", status)
	}
	check("refused", second)
	post(base+"/"+issued.ID+"/revoke", "lease-end", nil, http.StatusOK)
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) && pamPostgresRoleExists(t, pg, role) {
		time.Sleep(25 * time.Millisecond)
	}
	if pamPostgresRoleExists(t, pg, role) {
		t.Fatal("revocation did not remove the leased role")
	}

	// Pause expiry cleanup until the grant is already over. Its native
	// password deadline still applies and the lease cannot be revived.
	short := post(base, "lease-short", map[string]any{"provider": "per-project", "role": "readonly", "ttl_seconds": 5}, http.StatusCreated)
	expiring, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, short.ID)
	if err != nil || expiring.BackendRef == "" || time.Until(expiring.ExpiresAt) > 5*time.Second {
		t.Fatal("unexpected short lease")
	}
	time.Sleep(time.Until(expiring.ExpiresAt) + 50*time.Millisecond)
	if actual := pamPostgresRoleValidUntil(t, pg, expiring.BackendRef); !actual.Equal(expiring.ExpiresAt) || actual.After(time.Now()) {
		t.Fatal("the native password deadline drifted while the expiry worker was stopped")
	}
	status, response = secretsReqKey(t, h, http.MethodPost, base+"/"+short.ID+"/renew", issuer, "lease-too-late", payload)
	secret.Wipe(response)
	if status != http.StatusConflict {
		t.Fatalf("renewal after expiry returned HTTP %d", status)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunDynamicLeaseWorker(ctx) }()
	defer func() { cancel(); <-done }()
	until = time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		closed, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, short.ID)
		if err == nil && closed.RevocationStatus == store.DynamicSecretRevocationCompleted && !pamPostgresRoleExists(t, pg, expiring.BackendRef) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("expiry worker failed to remove the role and confirm cleanup")
}

// The provider stand-in issues the lease but cannot open a real renewal
// backend. Exercise the dispatcher's final attempt and restart boundary.
func TestPostgresRenewalUnconfirmedSurvivesInterruptedProjection(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111123"
	ctx := t.Context()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	provider.providerType = "postgresql"
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	defer stop()
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	lease, credential, err := lifecycle.IssueBound(ctx, provider.name, "reader", 20*time.Minute, "pg-issue", "sha256:issue")
	secret.Wipe(credential)
	if err != nil {
		t.Fatal(err)
	}
	stop()

	// Stop waiting after the operation and outbox entry are durable.
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	lifecycle.wake = cancel
	renew := func(ctx context.Context) error {
		_, err := lifecycle.RenewBound(ctx, lease.ID, 5*time.Minute, "pg-renew", "sha256:renew")
		return err
	}
	if err := renew(request); err == nil || request.Err() == nil {
		t.Fatal("renewal completed without a worker")
	}
	op, err := st.GetDynamicSecretOperationByIdempotencyKey(ctx, tenant, "pg-renew")
	if err != nil || op.Status != store.DynamicSecretOperationPending {
		t.Fatal("pending renewal not retained")
	}
	command := store.PostgresRenewalCommand{TenantEpoch: op.TenantEpoch, OperationID: op.OperationID}
	attempt, err := st.GetOutboxAttemptByKey(ctx, tenant, store.PostgresRenewalDestination, command.Key())
	if err != nil {
		t.Fatal(err)
	}
	row, err := outbox.Get(ctx, tenant, attempt.ID)
	if err != nil {
		t.Fatal(err)
	}
	msg := orchestrator.Message{ID: row.ID, TenantID: tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey,
		EffectLane: "dynsecret.provider:" + provider.name, Payload: row.Payload, Attempts: 10}
	handled, cause := dispatcher.Deliver(ctx, msg)
	if !handled || cause == nil {
		t.Fatal("unavailable provider reported success")
	}
	crash := errors.New("interrupted before projection")
	dispatcher.afterCanonicalAppend = func(e events.Event) error {
		if e.Type == projections.EventDynamicSecretRenewalUnconfirmed {
			return crash
		}
		return nil
	}
	if handled, err := dispatcher.DeliverTerminalFailure(ctx, msg, cause); !handled || !errors.Is(err, crash) {
		t.Fatalf("interrupted terminal outcome: %v", err)
	}
	dispatcher.afterCanonicalAppend = nil
	if handled, err := dispatcher.Deliver(ctx, msg); !handled || err != nil {
		t.Fatalf("restore terminal receipt: %v", err)
	}
	if err := renew(ctx); !errors.Is(err, dynsecret.ErrRenewalUnconfirmed) {
		t.Fatalf("retry returned %v", err)
	}
	op, err = st.GetDynamicSecretOperationByIdempotencyKey(ctx, tenant, "pg-renew")
	if err != nil || op.Status != store.DynamicSecretOperationFailed {
		t.Fatal("terminal outcome did not survive recovery")
	}
	current, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || !current.ExpiresAt.Equal(lease.ExpiresAt) {
		t.Fatal("failed renewal advanced the grant")
	}
	if _, found, err := log.EventByID(ctx, dynamicSecretEventID(tenant, op.TenantEpoch, "lease-renewed", op.OperationID)); err != nil || found {
		t.Fatal("failed renewal published a grant")
	}
}
