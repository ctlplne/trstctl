// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/store"
)

// A renewal that stopped before any certificate was signed names the host's
// slot problem when the host reported one: another job's key holds the slot,
// or the host lost this job's key. Both point at Retry renewal. Other reports
// keep the general not-signed cause.
func TestLatestHostRenewalFailureNamesAHostSlotProblem(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "22000000-0000-4000-8000-000000000501"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "slot causes"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ report, want string }{
		{transport.HostRenewSlotBusyDetail, store.RenewalCauseHostSlotBusy},
		{transport.HostRenewNoRetainedKeyDetail, store.RenewalCauseHostKeyLost},
		{"something the agent said", store.RenewalCauseNotSigned},
	} {
		identityID := fmt.Sprintf("22000000-0000-4000-8000-0000000005%02d", 10+i)
		if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID,
			Name: "slot.example.test", Kind: store.KindX509Certificate, Status: "renewal_failed", Attributes: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		var job int64
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,attempts,claim_attempts)
				VALUES($1,'endpoint.renew',$2,$3,'host',1,1) RETURNING id`,
				tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":"t-slot"}`, identityID)), fmt.Sprintf("slot-cause-%d", i)).Scan(&job); err != nil {
				return err
			}
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: fmt.Sprintf("22000000-0000-4000-8000-0000000006%02d", i), TenantID: tenantA, OutboxID: &job, IdentityID: &identityID,
				Destination: "connector.deploy", Connector: "nginx", Target: "slot-target", Status: "failed", Attempts: 1,
				Reason: store.AgentFailureReported, Detail: "attempt failed on enrolled agent host-1; delivery is not confirmed: " + tc.report,
			})
		}); err != nil {
			t.Fatal(err)
		}
		failure, found, err := s.LatestHostRenewalFailure(ctx, tenantA, identityID)
		if err != nil || !found || failure.JobID != job || failure.Cause != tc.want {
			t.Fatalf("cause for %q = %+v, %v, %v; want %q", tc.report, failure, found, err, tc.want)
		}
	}
}

// The retired list names ended renewal jobs at the target whose identity left
// service, newest first; jobs of a serving identity, open jobs and other
// targets stay out.
func TestHostRenewalRetiredJobsNamesEndedJobsOfIdentitiesOutOfService(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "22000000-0000-4000-8000-000000000701"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "retired jobs"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	identity := func(id, status string) {
		t.Helper()
		if err := s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, OwnerID: ownerID,
			Name: "retired.example.test", Kind: store.KindX509Certificate, Status: status, Attributes: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	const revoked, retired, serving = "22000000-0000-4000-8000-000000000711", "22000000-0000-4000-8000-000000000712", "22000000-0000-4000-8000-000000000713"
	identity(revoked, "revoked")
	identity(retired, "retired")
	identity(serving, "deployed")
	job := func(identityID, target, status string) int64 {
		t.Helper()
		var id int64
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,status)
				VALUES($1,'endpoint.renew',$2,$3,'host',$4) RETURNING id`,
				tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":%q}`, identityID, target)),
				fmt.Sprintf("retired-%s-%s-%s", identityID[len(identityID)-3:], target, status), status).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	cancelled := job(revoked, "t-1", "cancelled")
	failed := job(retired, "t-1", "failed")
	open := job(revoked, "t-1", "pending")
	servingEnded := job(serving, "t-1", "cancelled")
	otherTarget := job(revoked, "t-2", "cancelled")
	var got []int64
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var err error
		got, err = s.HostRenewalRetiredJobsTx(ctx, tx, tenantA, "t-1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []int64{failed, cancelled}) {
		t.Fatalf("retired jobs = %v; want %v (open %d, serving %d, other target %d excluded)", got, []int64{failed, cancelled}, open, servingEnded, otherTarget)
	}
}
