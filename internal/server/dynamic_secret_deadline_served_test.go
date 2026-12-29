// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

// Exercise the production worker interval. An interval override can hide a
// credential that is usable long after its grant ends.
func TestServedLeaseDeadlinePreemptsSafetySweep(t *testing.T) {
	b := newServedDynamicSecretBackend()
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), withDynamicSecretBackend(b, 0))
	registerServedTenant(t, h, "timed grants")
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.srv.RunDispatcher(ctx) }()
	t.Cleanup(func() { cancel(); <-stopped })
	start := func() func() {
		worker, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); h.srv.RunDynamicLeaseWorker(worker) }()
		return func() { stop(); <-done }
	}
	stop := start()
	t.Cleanup(func() { stop() })
	type receipt struct {
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	issue := func(role string, ttl int) receipt {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/leases", tok, map[string]any{"provider": "stub", "role": role, "ttl_seconds": ttl})
		var r receipt
		if status != http.StatusCreated || json.Unmarshal(body, &r) != nil || r.ID == "" || r.ExpiresAt.IsZero() {
			t.Fatalf("issue %s: HTTP %d", role, status)
		}
		return r
	}
	wait := func(r receipt) {
		t.Helper()
		for time.Now().Before(r.ExpiresAt.Add(3 * time.Second)) {
			row, err := h.store.GetDynamicSecretLease(ctx, h.tenant, r.ID)
			if err != nil {
				t.Fatal(err)
			}
			if row.RevokedAt != nil && row.RevokedAt.Before(r.ExpiresAt) {
				t.Fatal("worker revoked a renewed lease at the old deadline")
			}
			if row.RevocationStatus == store.DynamicSecretRevocationCompleted {
				if row.RevokedAt == nil || row.State != store.DynamicSecretLeaseRevoked {
					t.Fatal("completed without closure")
				}
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatal("the grant is still usable or unconfirmed three seconds beyond its deadline")
	}
	// Seed the next wake from durable state, then move it earlier while running.
	later := issue("readonly", 60)
	stop()
	stop = start()
	changed := issue("short", 2)
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/leases/"+changed.ID+"/renew", tok, map[string]any{"extend_seconds": 3})
	var renewed receipt
	if status != http.StatusOK || json.Unmarshal(body, &renewed) != nil || renewed.ID != changed.ID || !renewed.ExpiresAt.Equal(changed.ExpiresAt.Add(3*time.Second)) {
		t.Fatalf("renew: HTTP %d", status)
	}
	short := issue("short", 1)
	wait(short)
	// Restart the worker while the extended lease is still active. It must
	// reconstruct the next deadline and leave the later grant untouched.
	stop()
	stop = start()
	wait(renewed)
	row, err := h.store.GetDynamicSecretLease(ctx, h.tenant, later.ID)
	if err != nil || row.State != store.DynamicSecretLeaseActive || b.revokedCount() != 2 {
		t.Fatalf("wrong grant removed, revoked=%d err=%v", b.revokedCount(), err)
	}
}

func TestLeaseDeadlineRechecksAuthorityAndDrainsOtherGrants(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111126"
	ctx := context.Background()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	defer stop()
	build := func() *durableDynamicSecretLifecycle {
		t.Helper()
		l, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := build()
	issue := func(name string, ttl time.Duration) store.DynamicSecretLease {
		t.Helper()
		lease, credential, err := l.IssueBound(ctx, provider.name, "reader", ttl, name, "sha256:"+name)
		secret.Wipe(credential)
		if err != nil {
			t.Fatal(err)
		}
		row, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	first := issue("deadline-one", 10*time.Minute)
	second := issue("deadline-two", 12*time.Minute)
	renewed := issue("deadline-three", 14*time.Minute)
	if _, err := l.RenewBound(ctx, renewed.ID, time.Minute, "deadline-renew", "sha256:deadline-renew"); err != nil {
		t.Fatal(err)
	}
	l = build()
	if next, err := l.NextLeaseDeadline(ctx); err != nil || !next.Equal(first.ExpiresAt) {
		t.Fatalf("restart lost first deadline %v %v", next, err)
	}
	if ok, err := l.revokeLease(ctx, renewed.ID, renewed.TenantEpoch, renewed.ExpiresAt); err != nil || ok {
		t.Fatalf("stale renewal snapshot %v %v", ok, err)
	}
	if ok, err := l.revokeLease(ctx, second.ID, "old-registration", second.ExpiresAt); err != nil || ok {
		t.Fatalf("stale tenant snapshot %v %v", ok, err)
	}
	if err := st.WithDynamicSecretRevocationPublication(ctx, tenant, first.ID, func(ctx context.Context) error {
		if _, err := l.Renew(ctx, first.ID, time.Minute); !errors.Is(err, store.ErrResourceAdmissionBusy) {
			t.Fatalf("renewal bypassed publication lock: %v", err)
		}
		n, err := l.ExpireDue(ctx, second.ExpiresAt)
		if !errors.Is(err, store.ErrResourceAdmissionBusy) || n != 1 {
			t.Fatalf("busy first lease blocked the second, n=%d err=%v", n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.ExpireDue(ctx, second.ExpiresAt); err != nil || n != 1 {
		t.Fatalf("retry, n=%d err=%v", n, err)
	}
	if next, err := l.NextLeaseDeadline(ctx); err != nil || !next.Equal(renewed.ExpiresAt.Add(time.Minute)) {
		t.Fatalf("lost extended lease %v %v", next, err)
	}
	late := issue("missed-expiry", time.Second)
	time.Sleep(time.Until(late.ExpiresAt))
	if _, err := l.RenewBound(ctx, late.ID, time.Minute, "renew-late", "sha256:renew-late"); !errors.Is(err, dynsecret.ErrLeaseNotActive) {
		t.Fatalf("bound renewal after deadline: %v", err)
	}
	if _, err := l.Renew(ctx, late.ID, time.Minute); !errors.Is(err, dynsecret.ErrLeaseNotActive) {
		t.Fatalf("legacy renewal after deadline: %v", err)
	}
}
