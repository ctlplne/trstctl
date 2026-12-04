// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestC0502GatewaySessionPassIsFairAndComplete: more than a page of
// sooner-expiring gateway sessions in one tenant leaves another tenant's
// session at the head of the pass, and walking the pages reaches every row.
func TestC0502GatewaySessionPassIsFairAndComplete(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	now := time.Now().UTC()
	insert := func(tx pgx.Tx, tenantID, sessionID string, expires time.Time) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_sessions (tenant_id, id, target_type, target_id, role, status, subject,
			requested_by, backend_ref, started_at, expires_at, delivery)
			VALUES ($1, $2, 'ssh', 'bastion', 'deploy', 'active', 'alice', 'alice', 'bastion', $3, $4, 'gateway')`,
			tenantID, sessionID, now.Add(-time.Minute), expires)
		return err
	}
	const crowd = 250
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i := 0; i < crowd; i++ {
			if err := insert(tx, tenantA, fmt.Sprintf("a0000000-0000-4000-8000-%012d", i), now.Add(time.Minute+time.Duration(i)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const victim = "b0000000-0000-4000-8000-000000000001"
	if err := st.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return insert(tx, tenantB, victim, now.Add(50*time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string]func(context.Context, time.Time, int, int) (int, int, error){
		"gateway health": func(ctx context.Context, now time.Time, limit, offset int) (int, int, error) {
			rows, err := st.ListActiveGatewayPAMSessions(ctx, now, limit, offset)
			at := -1
			for i, r := range rows {
				if r.TenantID == tenantB && r.ID == victim {
					at = i
				}
			}
			return len(rows), at, err
		},
		"job repair": func(ctx context.Context, now time.Time, limit, offset int) (int, int, error) {
			rows, err := st.ListPAMGatewaySessionsForJobRepair(ctx, now, limit, offset)
			at := -1
			for i, r := range rows {
				if r.TenantID == tenantB && r.ID == victim {
					at = i
				}
			}
			return len(rows), at, err
		},
	} {
		n, at, err := list(ctx, now, 200, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n != 200 || at < 0 || at > 1 {
			t.Fatalf("%s: first page has %d rows and the other tenant's session at position %d, want it in the first two", name, n, at)
		}
		total := n
		for offset := 200; ; offset += 200 {
			n, _, err := list(ctx, now, 200, offset)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			total += n
			if n < 200 {
				break
			}
		}
		if total != crowd+1 {
			t.Fatalf("%s: walking the pages reached %d sessions, want %d", name, total, crowd+1)
		}
	}
}
