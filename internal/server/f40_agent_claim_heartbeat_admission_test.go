// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestF40BusyHeartbeatRetainsCurrentLeaseAndRetryableStatus(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = 1 })
	ids := f40EnqueueExtensionProbes(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	first, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 60})
	if err != nil || first == nil || len(first.Jobs) != 1 || first.Jobs[0].JobID != agentWireJobID(h.tenant, ids[0]) {
		t.Fatalf("busy heartbeat fixture: response=%+v err=%v", first, err)
	}
	job := first.Jobs[0]
	agentID := agentRowID(h.tenant, h.agent)
	var originalHolder string
	var originalAttempt int
	var originalExpiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claimed_by_agent_id::text,claim_attempts,claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&originalHolder, &originalAttempt, &originalExpiry); err != nil {
		t.Fatal(err)
	}
	gate, err := h.store.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := gate.Rollback(cleanup); err != nil {
				t.Errorf("release exact quota admission holder: %v", err)
			}
		}
	}()
	// Same public admission namespace, without calling a candidate-only helper.
	if _, err := gate.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "agent-claim-quota\x1f"+h.tenant+"\x1f"+agentID); err != nil {
		t.Fatal(err)
	}
	bounded, stop := context.WithTimeout(ctx, 3*time.Second)
	response, err := h.client.ReportJobResult(bounded, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
	stop()
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("transient admission became a final lease answer: response=%+v code=%v err=%v", response, status.Code(err), err)
	}
	var holder string
	var attempt int
	var expires time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claimed_by_agent_id::text,claim_attempts,claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&holder, &attempt, &expires); err != nil || holder != originalHolder || attempt != originalAttempt || !expires.Equal(originalExpiry) {
		t.Fatalf("busy extension changed original authority: holder=%s attempt=%d expiry=%v err=%v", holder, attempt, expires, err)
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	released = true
	response, err = h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
	if err != nil || response == nil || !response.Accepted {
		t.Fatalf("live heartbeat could not retry admission: response=%+v err=%v", response, err)
	}
	if held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentID, time.Now()); err != nil || held != 1 {
		t.Fatalf("busy/retry changed quota denominator=%d err=%v", held, err)
	}
}

func TestF40HeartbeatRowWaitCannotExtendExpiredAttempt(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = 1 })
	ids := f40EnqueueExtensionProbes(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	first, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 10})
	if err != nil || first == nil || len(first.Jobs) != 1 || first.Jobs[0].JobID != agentWireJobID(h.tenant, ids[0]) {
		t.Fatalf("row wait fixture: response=%+v err=%v", first, err)
	}
	job := first.Jobs[0]
	gate, err := h.store.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	released, started := false, false
	done := make(chan struct{})
	release := func(cleanup context.Context) error {
		if released {
			return nil
		}
		err := gate.Rollback(cleanup)
		if err == nil {
			released = true
		}
		return err
	}
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := release(cleanup); err != nil {
			t.Errorf("release exact row holder: %v", err)
		}
		if started {
			select {
			case <-done:
			case <-cleanup.Done():
				t.Error("owned row-wait heartbeat did not finish")
			}
		}
	}()
	var originalExpiry time.Time
	if err := gate.QueryRow(ctx, `SELECT claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2 AND claim_attempts=$3 FOR UPDATE`, h.tenant, ids[0], job.Attempt).Scan(&originalExpiry); err != nil {
		t.Fatal(err)
	}
	var holder int
	if err := gate.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	type extension struct {
		response *transport.ReportJobResultResponse
		err      error
	}
	result := make(chan extension, 1)
	started = true
	go func() {
		defer close(done)
		response, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
		result <- extension{response, err}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	observedBeforeExpiry := false
	for {
		var blocked int
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*)::int FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid))`, holder).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		var databaseNow time.Time
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT clock_timestamp() FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&databaseNow); err != nil {
			t.Fatal(err)
		}
		if blocked == 1 && databaseNow.Before(originalExpiry) {
			observedBeforeExpiry = true
		}
		if !databaseNow.Before(originalExpiry) {
			if !observedBeforeExpiry || blocked != 1 {
				t.Fatalf("owned row wait did not cross actual expiry: observed=%v blocked=%d", observedBeforeExpiry, blocked)
			}
			break
		}
		select {
		case <-done:
			t.Fatal("heartbeat returned before owned row release")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if err := release(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case extended := <-result:
		if extended.err != nil || extended.response == nil || extended.response.Accepted {
			t.Fatalf("row-wait heartbeat revived expired authority: response=%+v err=%v", extended.response, extended.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var expiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2 AND claim_attempts=$3`, h.tenant, ids[0], job.Attempt).Scan(&expiry); err != nil || !expiry.Equal(originalExpiry) {
		t.Fatalf("row wait changed expired original deadline: expiry=%v err=%v", expiry, err)
	}
	refill, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	if err != nil || refill == nil || len(refill.Jobs) != 1 {
		t.Fatalf("expired row did not release capacity: response=%+v err=%v", refill, err)
	}
	if held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentRowID(h.tenant, h.agent), time.Now()); err != nil || held != 1 {
		t.Fatalf("row wait/refill live count=%d err=%v", held, err)
	}
}
