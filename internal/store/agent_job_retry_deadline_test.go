// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestAgentJobClaimHonorsRetryDeadline(t *testing.T) {
	ctx := t.Context()
	st, tenantID := newStore(t), tenantA
	seedAgentJobTenant(t, ctx, st, tenantID)
	seedJobs(t, ctx, st, tenantID, 1, jobDeploy)
	now := time.Now().UTC()
	due := now.Add(time.Minute)
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET agent_next_attempt_at=$2 WHERE tenant_id=$1 AND destination=$3`, tenantID, due, jobDeploy)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const agentID = "55555555-5555-5555-5555-555555555555"
	before, err := st.ClaimAgentJobs(ctx, tenantID, agentID, []string{jobDeploy}, nil, 1, time.Minute, now)
	if err != nil || len(before) != 0 {
		t.Fatalf("job was claimed before its retry deadline: jobs=%d err=%v", len(before), err)
	}
	after, err := st.ClaimAgentJobs(ctx, tenantID, agentID, []string{jobDeploy}, nil, 1, time.Minute, due.Add(time.Millisecond))
	if err != nil || len(after) != 1 {
		t.Fatalf("due job was not claimable: jobs=%d err=%v", len(after), err)
	}
}

func TestAgentFailureBackoffIsIndependentAndBounded(t *testing.T) {
	ctx := t.Context()
	st, tenantID := newStore(t), tenantA
	seedAgentJobTenant(t, ctx, st, tenantID)
	seedJobs(t, ctx, st, tenantID, 1, jobDeploy)
	const agentID = "55555555-5555-5555-5555-555555555555"
	now := time.Now().UTC()
	// The dispatcher's independent deferral must not prevent first host work.
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET next_attempt_at=$2 WHERE tenant_id=$1`, tenantID, now.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var previous store.AgentJob
	for attempt := 1; attempt <= 8; attempt++ {
		jobs, err := st.ClaimAgentJobs(ctx, tenantID, agentID, []string{jobDeploy}, nil, 1, time.Minute, now)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("claim %d: jobs=%d err=%v", attempt, len(jobs), err)
		}
		job := jobs[0]
		if previous.ID != 0 {
			if ok, err := st.ReleaseAgentJob(ctx, tenantID, agentID, previous.ID, previous.ClaimAttempts, "late failure", now); err != nil || ok {
				t.Fatalf("late report released newer generation: accepted=%v err=%v", ok, err)
			}
		}
		if ok, err := st.ReleaseAgentJob(ctx, tenantID, agentID, job.ID, job.ClaimAttempts, "failed", now); err != nil || !ok {
			t.Fatalf("release %d: accepted=%v err=%v", attempt, ok, err)
		}
		var deadline time.Time
		if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT agent_next_attempt_at FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantID, job.ID).Scan(&deadline)
		}); err != nil {
			t.Fatal(err)
		}
		ceiling := min(60*time.Second, 5*time.Second<<(attempt-1))
		if delay := deadline.Sub(now); delay < ceiling/2 || delay > ceiling {
			t.Fatalf("attempt %d delay=%s outside %s..%s", attempt, delay, ceiling/2, ceiling)
		}
		if early, err := st.ClaimAgentJobs(ctx, tenantID, agentID, []string{jobDeploy}, nil, 1, time.Minute, deadline.Add(-time.Millisecond)); err != nil || len(early) != 0 {
			t.Fatalf("claimed before deadline: jobs=%d err=%v", len(early), err)
		}
		previous, now = job, deadline.Add(time.Millisecond)
	}
}

// In the last minutes of a certificate a failed renewal is tried more often, so that the
// repair of a host still comes in time. Once the certificate has ended, the ordinary pace holds.
func TestFailedRenewalIsTriedMoreOftenBeforeTheCertificateEnds(t *testing.T) {
	ctx := t.Context()
	st, tenantID := newStore(t), tenantA
	seedAgentJobTenant(t, ctx, st, tenantID)
	const agentID = "55555555-5555-5555-5555-555555555555"
	now := time.Now().UTC().Truncate(time.Microsecond)
	for name, tc := range map[string]struct{ left, longest time.Duration }{
		"100 seconds left": {100 * time.Second, 10 * time.Second},
		"20 seconds left":  {20 * time.Second, 5 * time.Second},
		"a month left":     {30 * 24 * time.Hour, 60 * time.Second},
		"already ended":    {-time.Minute, 60 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			certificateID, notBefore, notAfter := googleuuid.NewString(), now.Add(-time.Hour), now.Add(tc.left)
			var jobID int64
			if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
				if err := st.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{ID: certificateID, TenantID: tenantID, Subject: "CN=portal.test",
					Fingerprint: strings.ReplaceAll(certificateID, "-", ""), Serial: certificateID[:8], Source: "issued", NotBefore: &notBefore, NotAfter: &notAfter, CreatedAt: now}); err != nil {
					return err
				}
				return tx.QueryRow(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, claimed_by_agent_id, claim_expires_at, claim_attempts)
					VALUES ($1, 'endpoint.renew', $2, $3, $4, $5, 5) RETURNING id`,
					tenantID, []byte(`{"predecessor_certificate_id":"`+certificateID+`"}`), certificateID, agentID, now.Add(time.Minute)).Scan(&jobID)
			}); err != nil {
				t.Fatal(err)
			}
			if ok, err := st.ReleaseAgentJob(ctx, tenantID, agentID, jobID, 5, "failed", now); err != nil || !ok {
				t.Fatalf("release: accepted=%v err=%v", ok, err)
			}
			var next time.Time
			if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT agent_next_attempt_at FROM outbox WHERE tenant_id = $1 AND id = $2`, tenantID, jobID).Scan(&next)
			}); err != nil {
				t.Fatal(err)
			}
			if delay := next.Sub(now); delay < tc.longest/2 || delay > tc.longest {
				t.Fatalf("the fifth failure waits %s, want between %s and %s", delay, tc.longest/2, tc.longest)
			}
		})
	}
}
