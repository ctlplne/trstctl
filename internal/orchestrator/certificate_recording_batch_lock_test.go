// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Count driver dispatches while executing every statement against PostgreSQL.
// The scope check leads the batch that takes the locks, so a transaction of another
// tenant takes none of them; lock ordering and ownership are covered by the concurrent
// writer/rebuild tests in certificate_recording_lock_test.go.
func TestCertificateRecordingLockBatchesAfterTenantValidation(t *testing.T) {
	s, _, _ := recordingSpine(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		measured := &recordingLockDispatchTx{recoveryWorkTx: recoveryWorkTx{Tx: tx}}
		if err := s.LockCertificateRecordingTx(ctx, measured, tenantA, "bounded-lock-dispatch"); err != nil {
			return err
		}
		if measured.calls != 0 || measured.batches != 1 {
			t.Errorf("recording lock used %d individual calls and %d batches; want one batch", measured.calls, measured.batches)
		}
		// The batch must be drained, leaving this transaction usable.
		var scoped bool
		if err := tx.QueryRow(ctx, `SELECT current_setting('trstctl.tenant_id',true)::uuid=$1::uuid`, tenantA).Scan(&scoped); err != nil || !scoped {
			t.Fatalf("transaction unusable after recording lock: scoped=%t err=%v", scoped, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A transaction of another tenant is refused before it asks for any lock: were it to
	// ask, it would wait here for the tenant's own recording.
	if err := s.WithTenant(ctx, tenantB, func(owner pgx.Tx) error {
		if err := s.LockCertificateRecordingTx(ctx, owner, tenantB, "wrong-tenant"); err != nil {
			return err
		}
		refusal, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		err := s.WithTenant(refusal, tenantA, func(tx pgx.Tx) error {
			return s.LockCertificateRecordingTx(refusal, tx, tenantB, "wrong-tenant")
		})
		if err == nil || refusal.Err() != nil || !strings.Contains(err.Error(), "AN-1") {
			t.Errorf("another tenant's transaction reached recording locks: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type recordingLockDispatchTx struct {
	recoveryWorkTx
	batches uint64
}

func (tx *recordingLockDispatchTx) SendBatch(ctx context.Context, batch *pgx.Batch) pgx.BatchResults {
	tx.batches++
	return tx.Tx.SendBatch(ctx, batch)
}
