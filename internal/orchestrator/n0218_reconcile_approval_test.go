// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// N0218: a retained start event whose approval was consumed by another event
// must not be healed into outbox jobs.
func TestN0218ReconcileSkipsStartWhoseApprovalWentToAnotherEvent(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const runID, assetID, requestID = "n0218-run", "n0218-asset", "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyOperationApprovalRequestedTx(ctx, tx, store.OperationApprovalRequest{
			ID: requestID, TenantID: tenantA, IntentDigest: "digest", ResourceKind: "pqc", ResourceID: "r",
			Action: "start", Requester: "alice", RequiredApprovals: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, `UPDATE operation_approval_requests
		SET status='consumed', consumed_at=now(), consumed_event_id=$2 WHERE tenant_id=$1 AND id=$3`,
		tenantA, "00000000-0000-4000-8000-0000000000aa", requestID); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(projections.LicensedCryptoMigrationStarted{
		RunID: runID, AssetIDs: []string{assetID}, Queued: 1,
		Reissues: []projections.LicensedCryptoMigrationReissue{{RunID: runID, AssetID: assetID, Kind: "certificate-key"}},
		Approval: &store.OperationApprovalUse{RequestID: requestID},
	})
	if err != nil {
		t.Fatal(err)
	}
	log := openLogWithOptions(t, events.WithAppendAdmission(func(ctx context.Context, event events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		if event.Type != projections.EventLicensedCryptoMigrationStarted || !bytes.Equal(event.Data, data) {
			return events.Event{}, errors.New("unexpected fixture event")
		}
		return publish(ctx)
	}))
	if _, err := log.Append(ctx, events.Event{Type: projections.EventLicensedCryptoMigrationStarted, TenantID: tenantA, Data: data}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	healed, err := orch.ReconcileOutbox(ctx, log)
	if err != nil {
		t.Fatal(err)
	}
	if key := "licensed-crypto-migration:" + runID + ":" + assetID; healed != 0 || countOutbox(t, ctx, s.SystemPool(), tenantA, key) != 0 {
		t.Fatalf("healed=%d, want 0 for a start that lost its approval", healed)
	}
}

// N0218: a retained start event whose approval nobody consumed yet queues
// nothing; only the consuming event's own start may be healed.
func TestN0218ReconcileSkipsStartWhoseApprovalIsUnconsumed(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const requestID = "33333333-3333-4333-8333-333333333333"
	now := time.Now().UTC()
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyOperationApprovalRequestedTx(ctx, tx, store.OperationApprovalRequest{
			ID: requestID, TenantID: tenantA, IntentDigest: "digest", ResourceKind: "pqc", ResourceID: "r",
			Action: "start", Requester: "alice", RequiredApprovals: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
	}); err != nil {
		t.Fatal(err)
	}
	start := func(runID string) []byte {
		data, err := json.Marshal(projections.LicensedCryptoMigrationStarted{
			RunID: runID, AssetIDs: []string{"asset"}, Queued: 1,
			Reissues: []projections.LicensedCryptoMigrationReissue{{RunID: runID, AssetID: "asset", Kind: "certificate-key"}},
			Approval: &store.OperationApprovalUse{RequestID: requestID},
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	log := openLogWithOptions(t, events.WithAppendAdmission(func(ctx context.Context, event events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		if event.Type != projections.EventLicensedCryptoMigrationStarted {
			return events.Event{}, errors.New("unexpected fixture event")
		}
		return publish(ctx)
	}))
	if _, err := log.Append(ctx, events.Event{Type: projections.EventLicensedCryptoMigrationStarted, TenantID: tenantA, Data: start("n0218-open")}); err != nil {
		t.Fatal(err)
	}
	winner, err := log.Append(ctx, events.Event{ID: "44444444-4444-4444-8444-444444444444", Type: projections.EventLicensedCryptoMigrationStarted, TenantID: tenantA, Data: start("n0218-won")})
	if err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	if healed, err := orch.ReconcileOutbox(ctx, log); err != nil || healed != 0 {
		t.Fatalf("healed=%d err=%v, want nothing queued while the approval is unconsumed", healed, err)
	}
	if n := countOutbox(t, ctx, s.SystemPool(), tenantA, "licensed-crypto-migration:n0218-open:asset"); n != 0 {
		t.Fatalf("unconsumed start queued %d jobs", n)
	}
	// The consuming event is still healed on a later pass over the same log.
	if _, err := s.SystemPool().Exec(ctx, `UPDATE operation_approval_requests
		SET status='consumed', consumed_at=now(), consumed_event_id=$2 WHERE tenant_id=$1 AND id=$3`,
		tenantA, winner.ID, requestID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, `UPDATE outbox_reconciliation_checkpoint SET reconciled_seq = 0 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.ReconcileOutbox(ctx, log); err != nil {
		t.Fatal(err)
	}
	if n := countOutbox(t, ctx, s.SystemPool(), tenantA, "licensed-crypto-migration:n0218-won:asset"); n != 1 {
		t.Fatalf("consuming start queued %d jobs, want 1", n)
	}
	if n := countOutbox(t, ctx, s.SystemPool(), tenantA, "licensed-crypto-migration:n0218-open:asset"); n != 0 {
		t.Fatalf("losing start queued %d jobs after the approval was consumed elsewhere", n)
	}
}
