// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestC0527OrphanedRecordingIsNotStarvedByAnotherTenant: more than a window
// of older open recordings in one tenant leaves another tenant's orphaned
// recording inside the idle-seal worker's window.
func TestC0527OrphanedRecordingIsNotStarvedByAnotherTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	base := time.Now().UTC().Add(-3 * time.Hour)
	insert := func(tx pgx.Tx, tenantID, sessionID string, at time.Time) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_session_recordings
			(tenant_id, session_id, gateway_agent_id, status, started_at, last_chunk_at)
			VALUES ($1, $2, 'c0527c05-27c0-4527-8c05-27c0527c0527', 'recording', $3, $3)`, tenantID, sessionID, at)
		return err
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i := 0; i < 150; i++ {
			if err := insert(tx, tenantA, fmt.Sprintf("a0000000-0000-4000-8000-%012d", i), base.Add(time.Duration(i)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const orphan = "b0000000-0000-4000-8000-000000000001"
	if err := st.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return insert(tx, tenantB, orphan, base.Add(time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	open, err := st.ListOpenPAMRecordings(ctx, time.Now().UTC().Add(-time.Minute), 100)
	if err != nil {
		t.Fatal(err)
	}
	for i, rec := range open {
		if rec.TenantID == tenantB && rec.SessionID == orphan {
			if i > 1 {
				t.Fatalf("the other tenant's orphaned recording is at position %d", i)
			}
			return
		}
	}
	t.Fatalf("the other tenant's orphaned recording is outside the window of %d", len(open))
}
