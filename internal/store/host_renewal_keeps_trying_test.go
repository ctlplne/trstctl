// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The scheduler starts another host renewal after any number of renewals that ended
// before they changed the host, and also after one that a retry or an operator
// cancelled. It leaves a failure alone only when the host may have changed.
func TestSchedulerKeepsTryingAfterHostRenewalsThatChangedNothing(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "keeps trying"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "keeps-trying.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	failedJob := func(status, lastError string) {
		t.Helper()
		n++
		receiptID := fmt.Sprintf("22000000-0000-4000-8000-0000000007%02d", n)
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			var job int64
			if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,status,last_error,attempts,claim_attempts)
				VALUES($1,'endpoint.renew',$2,$3,'host',$4,$5,1,1) RETURNING id`,
				tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":"t-keep"}`, identity.ID)), fmt.Sprintf("keeps-%d", n), status, lastError).Scan(&job); err != nil {
				return err
			}
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: receiptID, TenantID: tenantA, OutboxID: &job, IdentityID: &identity.ID,
				Destination: "connector.deploy", Connector: "nginx", Target: "keep-target", Status: "failed", Attempts: 1,
				Reason: store.AgentFailureReported, Detail: "attempt failed", UpdatedAt: time.Now().UTC(),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	blocked := func() bool {
		t.Helper()
		got, err := s.HasUnverifiedConnectorDeliveryAfterConfirmedServe(ctx, tenantA, identity.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, reason := range []string{store.OutboxLastErrorHostSlotBusy, store.OutboxLastErrorHostKeyNotRetained,
		store.OutboxLastErrorHostCertificateExpired, store.OutboxLastErrorHostSlotBusy, store.OutboxLastErrorHostRefused, store.OutboxLastErrorHostSlotBusy} {
		failedJob("failed", reason)
		if blocked() {
			t.Fatalf("the scheduler stopped after %d host renewals that changed nothing (%s)", n, reason)
		}
	}
	failedJob("cancelled", store.OutboxLastErrorSupersededByRetry)
	if blocked() {
		t.Fatal("a host renewal that a retry replaced stopped the scheduler for good")
	}
	failedJob("failed", "something that may have changed the host")
	if !blocked() {
		t.Fatal("a failure that may have changed the host did not stop the scheduler")
	}
}

// A renewal job names every ended job of its target to the agent, also when an older
// job of the target is still open: the open job's key is not in the list.
func TestEndedHostRenewalJobsAreNamedAboveAnOpenOne(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	job := func(key, status string) int64 {
		t.Helper()
		var id int64
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,status)
				VALUES($1,'endpoint.renew',$2,$3,'host',$4) RETURNING id`,
				tenantA, []byte(`{"identity_id":"22000000-0000-4000-8000-000000000801","target_id":"t-ended"}`), "ended-"+key, status).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	open := job("open", "pending")
	failed := job("failed", "failed")
	cancelled := job("cancelled", "cancelled")
	delivered := job("delivered", "delivered")
	var got []int64
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var err error
		got, err = s.HostRenewalEndedJobsTx(ctx, tx, tenantA, "t-ended")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if want := []int64{delivered, cancelled, failed}; !slices.Equal(got, want) {
		t.Fatalf("ended jobs = %v, want %v (open job %d stays out)", got, want, open)
	}
}

// A run whose host job was cancelled is found for its result to be recorded, so that it
// does not read "running" for ever.
func TestRunOfACancelledHostJobIsPendingItsResult(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "cancelled runs"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "cancelled-run.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var jobID int64
	const runID, key = "22000000-0000-4000-8000-000000000901", "run-key"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		payload, _ := json.Marshal(map[string]string{"identity_id": identity.ID, "rotation_run_id": runID})
		if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,status,last_error)
			VALUES($1,'endpoint.renew',$2,$3,'host','cancelled',$4) RETURNING id`,
			tenantA, payload, "host-renew:renew:"+key, store.OutboxLastErrorSupersededByRetry).Scan(&jobID); err != nil {
			return err
		}
		return s.ApplyRotationRunRecordedTx(ctx, tx, store.RotationRun{ID: runID, TenantID: tenantA, IdentityID: identity.ID,
			Status: "running", Trigger: "scheduler", IdempotencyKey: key, CreatedAt: now, UpdatedAt: now, FirstEventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	ids, err := s.PendingHostRotationResults(ctx, tenantA, 0)
	if err != nil || !slices.Equal(ids, []int64{jobID}) {
		t.Fatalf("pending host rotation results = %v, %v; want the cancelled job %d", ids, err, jobID)
	}
	job, err := s.GetHostRotationJob(ctx, tenantA, jobID)
	if err != nil || job.Status != "cancelled" || job.LastError != store.OutboxLastErrorSupersededByRetry {
		t.Fatalf("job = %+v, %v", job, err)
	}
}
