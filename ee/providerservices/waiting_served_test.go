// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A lapsed license sends nothing new and loses nothing accepted: the queued
// period waits with its reason, and goes out once the license is back.
func TestServedLapsedLicenseKeepsAcceptedPeriodUntilRenewal(t *testing.T) {
	ctx := context.Background()
	const hmacKey, bearer = "billing-lapse-shared-key", "billing-lapse-bearer"
	receiver := newBillingReceiver(t, hmacKey, bearer)
	var licensed atomic.Bool
	target := config.ProviderBillingTarget{ID: "psa", Type: "json", Endpoint: receiver.srv.URL + "/usage", AllowInsecureLoopback: true,
		SigningKeyRef: writeServedCredentialFile(t, "billing-hmac", hmacKey), TokenRef: writeServedCredentialFile(t, "billing-bearer", bearer)}
	h := newServedHarness(t, config.Protocols{}, func(d *testDeps) {
		d.BillingSync = config.ProviderBillingSync{Targets: []config.ProviderBillingTarget{target}}
		d.Writable = licensed.Load
	})
	registerServedTenant(t, h, "lapsed license customer")
	if _, err := h.store.SystemPool().Exec(ctx, `INSERT INTO provider_billing_companies (tenant_id, target_id, external_company_id, mapped_by, mapped_at)
		VALUES ($1, 'psa', 'COMPANY-A', 'operator@example.test', now())`, h.tenant); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC)
	push := projections.BillingSyncPushEvent{TargetID: "psa", PeriodStart: start, PeriodEnd: start.AddDate(0, 1, 0), ExternalCompanyID: "COMPANY-A",
		EvidenceDigest: "sha256:aug", EvidenceJWS: "eyJhbGciOiJSUzI1NiJ9.e30.c2ln",
		Lines: []projections.BillingUsageLine{{Meter: "agents", Kind: "gauge", Value: 3}}}
	if queued, err := h.orch.QueueBillingSyncPush(ctx, h.tenant, push); err != nil || !queued {
		t.Fatalf("queue = %v %v", queued, err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	var status, reason string
	var attempts int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT status, attempts, coalesce(last_error, '') FROM outbox WHERE tenant_id = $1 AND destination = $2`,
		h.tenant, orchestrator.DestinationBillingSync).Scan(&status, &attempts, &reason); err != nil {
		t.Fatal(err)
	}
	receiver.mu.Lock()
	requests := receiver.requests
	receiver.mu.Unlock()
	if requests != 0 || status != "pending" || attempts != 0 || reason != orchestrator.ProviderLicenseWaitClass {
		t.Fatalf("while lapsed: requests=%d status=%s attempts=%d reason=%q", requests, status, attempts, reason)
	}
	if p, found, err := h.store.BillingSyncPushFor(ctx, h.tenant, "psa", start); err != nil || !found || p.Status != store.BillingSyncQueued {
		t.Fatalf("while lapsed the period reads %+v (%v %v), want queued", p, found, err)
	}

	licensed.Store(true)
	if _, err := h.store.SystemPool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		p, _, err := h.store.BillingSyncPushFor(ctx, h.tenant, "psa", start)
		if err != nil {
			t.Fatal(err)
		}
		if p.Status == store.BillingSyncDelivered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the period never went out after the renewal: %+v", p)
		}
		time.Sleep(200 * time.Millisecond)
	}
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	if receiver.requests != 1 || len(receiver.accepted) != 1 {
		t.Fatalf("after the renewal the receiver saw %d requests and accepted %d periods, want one", receiver.requests, len(receiver.accepted))
	}
}
