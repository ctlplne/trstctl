// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Accepted Provider work outlives the code that sends it: a program built without
// the Provider services keeps every queued row unsent, spends none of its
// attempts, records why, and says so on the Provider's status.
func TestServedProviderDeliveriesWaitWithoutTheProviderServices(t *testing.T) {
	ctx := context.Background()
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.License = testManagedOfferingLicenseManager(t)
		d.ManagedOfferingProviderTenantID = servedTestTenant
	})
	registerServedTenant(t, h, "Provider with accepted work")
	destinations := []string{orchestrator.DestinationBillingSync, orchestrator.DestinationPSATicket, orchestrator.DestinationRMMInventory,
		orchestrator.DestinationRMMAction, orchestrator.DestinationDocRecord}
	for _, destination := range destinations {
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := h.srv.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: destination,
				IdempotencyKey: "waits:" + destination, Payload: []byte(`{"target_id":"psa"}`)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Twice over, so that a row that used up an attempt or failed would show.
	for range 2 {
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.SystemPool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND destination = ANY($2)`,
			h.tenant, destinations); err != nil {
			t.Fatal(err)
		}
	}
	for _, destination := range destinations {
		var status, lastError string
		var attempts int
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT status, attempts, coalesce(last_error, '') FROM outbox WHERE tenant_id = $1 AND destination = $2`,
			h.tenant, destination).Scan(&status, &attempts, &lastError); err != nil {
			t.Fatal(err)
		}
		if status != "pending" || attempts != 0 || lastError != orchestrator.ProviderLicenseWaitClass {
			t.Fatalf("%s: status=%s attempts=%d reason=%q, want it waiting", destination, status, attempts, lastError)
		}
	}
	token := seedScopedTokenSubject(t, h.store, h.tenant, "provider-admin", "access:read")
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/managed-offering/status", token, "", nil)
	var status struct {
		Waiting int    `json:"waiting_provider_work"`
		Note    string `json:"waiting_provider_work_note"`
	}
	if err := json.Unmarshal(body, &status); err != nil || code != http.StatusOK || status.Waiting != len(destinations) || status.Note == "" {
		t.Fatalf("managed offering status = %d %s (%v)", code, body, err)
	}
}
