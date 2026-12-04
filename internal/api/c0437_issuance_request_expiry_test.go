// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// TestC0437ExpiredIssuanceRequestCannotBeApproved proves a request past its
// expires_at is refused with 409 before the sweep has marked it expired.
func TestC0437ExpiredIssuanceRequestCannotBeApproved(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenantID, "Expiry", "expiry"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expired, live := guuid.NewString(), guuid.NewString()
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for id, expires := range map[string]time.Time{expired: now.Add(-time.Minute), live: now.Add(time.Hour)} {
			if err := st.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{
				ID: id, TenantID: tenantID, Subject: "svc.example.test", Requester: "alice", ExpiresAt: expires, CreatedAt: now.Add(-time.Hour),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The orchestrator repeats the deadline: it refuses even without the API check.
	if _, err := orchestrator.NewOrchestrator(log, st, nil).DecideIssuanceRequest(ctx, tenantID, expired,
		issuancerequest.StateApproved, "bob", "ok", ""); !errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		t.Fatalf("orchestrator approved an expired request: %v", err)
	}
	a := New(st, nil, nil)
	err := a.refuseExpiredIssuanceRequest(ctx, tenantID, expired, issuancerequest.StateRequested)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusConflict {
		t.Fatalf("expired request: err = %v, want 409", err)
	}
	if err := a.refuseExpiredIssuanceRequest(ctx, tenantID, live, issuancerequest.StateRequested); err != nil {
		t.Fatalf("live request refused: %v", err)
	}
	if err := a.refuseExpiredIssuanceRequest(ctx, tenantID, guuid.NewString(), issuancerequest.StateRequested); err != nil {
		t.Fatalf("a missing request must be left to the orchestrator: %v", err)
	}
}
