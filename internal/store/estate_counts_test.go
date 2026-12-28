// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	gouuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

// A migration list holds the newest runs; the counts cover every run of the tenant.
func TestCountMigrationRunsCoversEveryRunOfTheTenant(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	statuses := []migration.RunStatus{migration.RunRunning, migration.RunPaused, migration.RunHalted, migration.RunPlanned}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for i, status := range statuses {
			run := migration.Run{ID: gouuid.NewString(), Status: status}
			if err := st.ApplyMigrationRunRecordedTx(ctx, tx, tenantA, run, uint64(i+1), at); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.CountMigrationRuns(ctx, tenantA)
	if err != nil || got != (store.MigrationRunCounts{Total: 4, Active: 3, Attention: 2}) {
		t.Fatalf("counts = %+v (%v), want total 4, active 3, attention 2", got, err)
	}
	if other, err := st.CountMigrationRuns(ctx, tenantB); err != nil || other.Total != 0 {
		t.Fatalf("tenant B counted tenant A's runs: %+v (%v)", other, err)
	}
}

// The issuance list holds the newest 200; the server counts the waiting ones in SQL.
func TestCountIssuanceRequestsCountsWaitingOnes(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedAgentJobTenant(t, ctx, st, tenantA)
	now := time.Now().UTC().Truncate(time.Microsecond)
	ids := make([]string, 3)
	for i := range ids {
		ids[i] = gouuid.NewString()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{
				ID: ids[i], TenantID: tenantA, Subject: fmt.Sprintf("count-%d.example.test", i), Requester: "requester",
				ExpiresAt: now.Add(48 * time.Hour), CreatedAt: now,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE issuance_requests SET status = 'denied' WHERE tenant_id = $1 AND id = $2`, tenantA, ids[0])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	total, open, err := st.CountIssuanceRequests(ctx, tenantA)
	if err != nil || total != 3 || open != 2 {
		t.Fatalf("total=%d open=%d (%v), want 3 and 2", total, open, err)
	}
	if total, open, err := st.CountIssuanceRequests(ctx, tenantB); err != nil || total != 0 || open != 0 {
		t.Fatalf("tenant B counted tenant A's requests: %d %d (%v)", total, open, err)
	}
}

// Signing operations are counted over all of them, with the transparency state
// the list shows.
func TestCountCodeSigningOperationsByTransparencyState(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const destination = "transparency.rekor"
	for i := 0; i < 3; i++ {
		op := store.CodeSigningOperation{
			TenantID: tenantA, OperationID: fmt.Sprintf("count-op-%d", i),
			IdempotencyKey: store.CodeSigningIdempotencyKeyRef(tenantA, fmt.Sprintf("count-%d", i)),
			Mode:           "key", RequestHash: strings.Repeat("b", 64), SealedCommand: []byte("sealed"), CreatedAt: now, UpdatedAt: now,
		}
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := st.ApplyCodeSigningIntentTx(ctx, tx, op, []byte(`{"operation_id":"`+op.OperationID+`"}`)); err != nil {
				return err
			}
			return st.ApplyCodeSigningCompletedTx(ctx, tx, tenantA, op.OperationID, op.RequestHash, []byte(`{"status":"signed"}`), destination,
				[]byte(`{"operation_id":"`+op.OperationID+`"}`), "", now.Add(time.Second))
		}); err != nil {
			t.Fatal(err)
		}
	}
	for op, status := range map[string]string{"count-op-0": "delivered", "count-op-1": "failed"} {
		if _, err := st.SystemPool().Exec(ctx, `UPDATE outbox SET status = $4 WHERE tenant_id = $1 AND destination = $2 AND idempotency_key = $3`,
			tenantA, destination, "codesign.rekor:"+op, status); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.CountCodeSigningOperations(ctx, tenantA, destination, "")
	if err != nil || got.Total != 3 || got.Verified != 1 || got.Failed != 1 {
		t.Fatalf("counts = %+v (%v), want 3 operations, 1 verified, 1 failed", got, err)
	}
	if other, err := st.CountCodeSigningOperations(ctx, tenantB, destination, ""); err != nil || other.Total != 0 {
		t.Fatalf("tenant B counted tenant A's operations: %+v (%v)", other, err)
	}
}
