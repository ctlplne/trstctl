// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
)

// Repeat delivery of an ambiguous device-wide operation can commit an
// administrator's next edit. Preserve the signed failure and stop this job.
func TestServedDeviceSaveStopsAutomaticRedelivery(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		terminal     bool
	}{
		{"uncertain", transport.DeviceSaveUnconfirmed, true},
		{"pending", transport.DeviceSaveBlocked, true},
		{"unrecognized", transport.DeviceSaveUnconfirmed + " extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const dest = "connector.deploy"
			h := agentJobHarness(t, dest)
			seedClaimableJob(t, ctx, h, dest, "device-save-"+tc.name)
			take := func() []transport.ClaimedJob {
				result, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{dest}, Limit: 1})
				if err != nil {
					t.Fatal(err)
				}
				return result.Jobs
			}
			jobs := take()
			if len(jobs) != 1 {
				t.Fatal("expected a job")
			}
			job := jobs[0]
			result, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, tc.reason, ""))
			if err != nil || !result.Accepted {
				t.Fatalf("failure receipt refused: %v", err)
			}
			if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				var state, reason string
				id := agentJobRow(h.tenant, job.JobID)
				err := tx.QueryRow(ctx, `SELECT status,coalesce(last_error,'') FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, id).Scan(&state, &reason)
				if err != nil {
					return err
				}
				if tc.terminal && (state != "failed" || reason != tc.reason) {
					t.Errorf("stored result %q, closed reason preserved=%v", state, reason == tc.reason)
				}
				_, err = tx.Exec(ctx, `UPDATE outbox SET agent_next_attempt_at=$3 WHERE tenant_id=$1 AND id=$2`, h.tenant, id, time.Now().Add(-time.Second))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			again := take()
			if tc.terminal && len(again) != 0 {
				t.Fatal("unsafe device-wide operation automatically reissued")
			}
			if !tc.terminal && (len(again) != 1 || again[0].Attempt != job.Attempt+1) {
				t.Fatal("unrecognized failure lost ordinary retry behavior")
			}
		})
	}
}

func TestDeviceSaveFailuresAreClosedAndKindBound(t *testing.T) {
	for _, kind := range []string{"connector.deploy", "connector.rollback", agentJobKindEndpointRenew} {
		for _, detail := range []string{transport.DeviceSaveUnconfirmed, transport.DeviceSaveBlocked} {
			if deviceSaveFailure(kind, detail) != detail {
				t.Fatal("lost device outcome")
			}
			for _, invalid := range []string{" " + detail, detail + " private", "private " + detail} {
				if deviceSaveFailure(kind, invalid) != "" {
					t.Fatal("retained untrusted agent text")
				}
			}
			if deviceSaveFailure("connector.test", detail) != "" {
				t.Fatal("wrong job kind")
			}
		}
	}
	if !transport.TakedownReasonContactedTarget(transport.DeviceSaveUnconfirmed) || transport.TakedownReasonContactedTarget(transport.DeviceSaveBlocked) {
		t.Fatal("incorrect takedown contact classification")
	}
}
