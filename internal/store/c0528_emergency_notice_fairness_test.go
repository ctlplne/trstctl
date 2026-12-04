// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestC0528LostEmergencyNoticeIsNotStarvedByAnotherTenant: with far more
// than one window of older grants in another tenant, the one grant whose
// notice was never queued is still inside the reconciler's window.
func TestC0528LostEmergencyNoticeIsNotStarvedByAnotherTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	base := time.Now().UTC().Add(-2 * time.Hour)
	insert := func(tx pgx.Tx, tenantID, sessionID string, openedAt time.Time, noticed bool) error {
		if _, err := tx.Exec(ctx, `INSERT INTO pam_emergency_grants
			(tenant_id, session_id, responder, reason, target_type, target_id, role, opened_at, expires_at, review_status)
			VALUES ($1, $2, 'responder', 'incident', 'database', 'db-1', 'admin', $3, $4, 'pending')`,
			tenantID, sessionID, openedAt, openedAt.Add(time.Hour)); err != nil {
			return err
		}
		if !noticed {
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
			VALUES ($1, 'notify.approval', '{}', $2)`, tenantID, "emergency-access:"+sessionID)
		return err
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i := 0; i < 150; i++ {
			// Half of the busy tenant's own notices are missing too.
			if err := insert(tx, tenantA, fmt.Sprintf("a0000000-0000-4000-8000-%012d", i), base.Add(time.Duration(i)*time.Second), i%2 == 0); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const lost = "b0000000-0000-4000-8000-000000000001"
	if err := st.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return insert(tx, tenantB, lost, base.Add(time.Hour), false)
	}); err != nil {
		t.Fatal(err)
	}
	grants, err := st.ListRecentPAMEmergencyGrants(ctx, base.Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	position := -1
	for i, g := range grants {
		if g.TenantID == tenantB && g.SessionID == lost {
			position = i
		}
	}
	if position < 0 || position > 1 {
		t.Fatalf("the other tenant's lost notice is at position %d of %d; want it among the first two", position, len(grants))
	}
}
