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

// TestC0503ListOpenRecordingsSkipsFailedSessions: sessions the worker passes
// as skipped leave the window, so rows that keep failing cannot hold it.
func TestC0503ListOpenRecordingsSkipsFailedSessions(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	base := time.Now().UTC().Add(-3 * time.Hour)
	ids := []string{"c0000000-0000-4000-8000-000000000001", "c0000000-0000-4000-8000-000000000002"}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i, id := range ids {
			if _, err := tx.Exec(ctx, `INSERT INTO pam_session_recordings
				(tenant_id, session_id, gateway_agent_id, status, started_at, last_chunk_at)
				VALUES ($1, $2, 'c0503c05-03c0-4503-8c05-03c0503c0503', 'recording', $3, $3)`, tenantA, id, base.Add(time.Duration(i)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-time.Minute)
	open, err := st.ListOpenPAMRecordingsSkipping(ctx, cutoff, 1, []string{ids[0]})
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 || open[0].SessionID != ids[1] {
		t.Fatalf("the skipped session still holds the window: %+v", open)
	}
}
