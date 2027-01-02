// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

func f40EnqueueExtensionProbes(t *testing.T, h *roleHarness) []int64 {
	t.Helper()
	ctx := t.Context()
	for i := 0; i < 3; i++ {
		key := fmt.Sprintf("f40-extension-probe-%d", i)
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: "revocation.probe", IdempotencyKey: key, Payload: []byte(`{"probe":"extension-fixture"}`), RequiredAgentRole: mtls.AgentRoleNetwork})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var ids []int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM outbox WHERE tenant_id=$1 AND destination='revocation.probe' AND starts_with(idempotency_key,'f40-extension-probe-') ORDER BY id`, h.tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 {
		t.Fatalf("owned extension fixture has %d rows, want3", len(ids))
	}
	return ids
}

// The trigger stops only extension of one exact owned attempt, after its
// UPDATE has reached the row. Its ten-second lease expires on the actual DB
// clock while held. A refill is allowed to return one job or a fast empty poll
// if a corrected implementation serializes admission with this extension.
// Neither policy may revive the expired old attempt after the barrier releases.
func TestF40DelayedExtensionCannotReviveExpiredLeaseAfterQuotaRefill(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = 1 })
	ids := f40EnqueueExtensionProbes(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	nonce := uuid.New()
	key := int64(binary.BigEndian.Uint64(nonce[:8]) & 0x7fffffffffffffff)
	name := "f40_extend_gate_" + strings.ReplaceAll(nonce.String(), "-", "")
	function := pgx.Identifier{"public", name}.Sanitize()
	trigger := pgx.Identifier{name}.Sanitize()
	gate, err := h.store.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	released, removed := false, false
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
	remove := func(cleanup context.Context) error {
		if removed {
			return nil
		}
		_, err := h.store.SystemPool().Exec(cleanup, "DROP TRIGGER IF EXISTS "+trigger+" ON public.outbox; DROP FUNCTION IF EXISTS "+function+"()")
		if err == nil {
			removed = true
		}
		return err
	}
	started := false
	done := make(chan struct{})
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := release(cleanup); err != nil {
			t.Errorf("release exact extension barrier: %v", err)
		}
		if started {
			select {
			case <-done:
			case <-cleanup.Done():
				t.Error("owned extension did not finish after cancellation/release")
			}
		}
		if err := remove(cleanup); err != nil {
			t.Errorf("remove exact extension trigger/function: %v", err)
		}
	}()
	if _, err := gate.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, key); err != nil {
		t.Fatal(err)
	}
	var holder int
	if err := gate.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(h.tenant); err != nil {
		t.Fatal(err)
	}
	statement := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $f40$
 BEGIN
  IF NEW.tenant_id='%s'::uuid AND NEW.id=%d AND NEW.claim_attempts=OLD.claim_attempts
     AND NEW.claim_expires_at>OLD.claim_expires_at THEN
   PERFORM pg_advisory_xact_lock(%d);
  END IF;
  RETURN NEW;
 END; $f40$;
 CREATE TRIGGER %s BEFORE UPDATE ON public.outbox FOR EACH ROW EXECUTE FUNCTION %s()`, function, h.tenant, ids[0], key, trigger, function)
	if _, err := h.store.SystemPool().Exec(ctx, statement); err != nil {
		t.Fatal(err)
	}
	first, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 10})
	if err != nil || first == nil || len(first.Jobs) != 1 || first.Jobs[0].JobID != agentWireJobID(h.tenant, ids[0]) {
		t.Fatalf("initial quota1 claim: response=%+v err=%v", first, err)
	}
	job := first.Jobs[0]
	var originalExpiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2 AND claim_attempts=$3`, h.tenant, ids[0], job.Attempt).Scan(&originalExpiry); err != nil {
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
		if blocked > 0 && databaseNow.Before(originalExpiry) {
			observedBeforeExpiry = true
		}
		if !databaseNow.Before(originalExpiry) {
			if !observedBeforeExpiry || blocked != 1 {
				t.Fatalf("fixture did not hold exactly one pre-expiry extension across DB expiry: observed=%v blocked=%d", observedBeforeExpiry, blocked)
			}
			break
		}
		select {
		case <-done:
			t.Fatal("extension returned before the owned barrier released")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	refillCtx, stopRefill := context.WithTimeout(ctx, 3*time.Second)
	refill, err := h.client.ClaimJobs(refillCtx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	stopRefill()
	if err != nil || refill == nil || len(refill.Jobs) > 1 {
		t.Fatalf("quota refill while extension was blocked: response=%+v err=%v", refill, err)
	}
	if err := release(ctx); err != nil {
		t.Fatal(err)
	}
	var extended extension
	select {
	case extended = <-result:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := remove(ctx); err != nil {
		t.Fatal(err)
	}
	held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentRowID(h.tenant, h.agent), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if extended.err != nil || extended.response == nil || extended.response.Accepted || held > 1 {
		t.Fatalf("expired heartbeat revived its old attempt after refill: accepted=%v error=%v live=%d refill=%d", extended.response, extended.err, held, len(refill.Jobs))
	}
	var retainedExpiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2 AND claim_attempts=$3`, h.tenant, ids[0], job.Attempt).Scan(&retainedExpiry); err != nil || !retainedExpiry.Equal(originalExpiry) {
		t.Fatalf("expired attempt metadata changed before reassignment: expiry=%v err=%v", retainedExpiry, err)
	}
	if len(refill.Jobs) == 0 {
		refill, err = h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
		if err != nil || refill == nil || len(refill.Jobs) != 1 {
			t.Fatalf("expired slot did not become claimable: response=%+v err=%v", refill, err)
		}
	}
	stale, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
	if err != nil || stale == nil || stale.Accepted {
		t.Fatalf("expired or superseded attempt renewed: response=%+v err=%v", stale, err)
	}
	if held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentRowID(h.tenant, h.agent), time.Now()); err != nil || held != 1 {
		t.Fatalf("refilled quota1 count=%d err=%v", held, err)
	}
}

func TestF40CurrentLeaseExtensionRetainsHolderAttemptAndTenantAuthority(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = 1 })
	foreign := uuid.NewString()
	if err := h.srv.orch.RegisterTenant(t.Context(), foreign, "Other extension tenant", "f40-foreign-"+foreign); err != nil {
		t.Fatal(err)
	}
	ids := f40EnqueueExtensionProbes(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	first, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 60})
	if err != nil || first == nil || len(first.Jobs) != 1 || first.Jobs[0].JobID != agentWireJobID(h.tenant, ids[0]) {
		t.Fatalf("live extension fixture: response=%+v err=%v", first, err)
	}
	job := first.Jobs[0]
	agentID := agentRowID(h.tenant, h.agent)
	var originalHolder string
	var originalAttempt int
	var originalExpiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claimed_by_agent_id::text, claim_attempts, claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&originalHolder, &originalAttempt, &originalExpiry); err != nil || originalHolder != agentID || originalAttempt != job.Attempt {
		t.Fatalf("original live claim authority: holder=%s attempt=%d err=%v", originalHolder, originalAttempt, err)
	}
	for _, test := range []struct {
		name, tenant, holder string
		attempt              int
	}{
		{"wrong-holder", h.tenant, agentRowID(h.tenant, "unrelated-extension-holder"), job.Attempt},
		{"wrong-attempt", h.tenant, agentID, job.Attempt + 1},
		{"other-existing-tenant", foreign, agentRowID(foreign, "unrelated-extension-holder"), job.Attempt},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			accepted, err := h.store.ExtendAgentJobClaim(ctx, test.tenant, test.holder, ids[0], test.attempt, now, now.Add(2*time.Minute))
			if err != nil || accepted {
				t.Fatalf("unauthorized extension accepted=%v err=%v", accepted, err)
			}
			var holder string
			var attempt int
			var expires time.Time
			if err := h.store.SystemPool().QueryRow(ctx, `SELECT claimed_by_agent_id::text, claim_attempts, claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&holder, &attempt, &expires); err != nil || holder != originalHolder || attempt != originalAttempt || !expires.Equal(originalExpiry) {
				t.Fatalf("refused extension mutated original authority: holder=%s attempt=%d expiry=%v err=%v", holder, attempt, expires, err)
			}
		})
	}
	extended, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
	if err != nil || extended == nil || !extended.Accepted {
		t.Fatalf("current authorized extension: response=%+v err=%v", extended, err)
	}
	var retainedHolder string
	var retainedAttempt int
	var extendedExpiry time.Time
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT claimed_by_agent_id::text, claim_attempts, claim_expires_at FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, ids[0]).Scan(&retainedHolder, &retainedAttempt, &extendedExpiry); err != nil || retainedHolder != originalHolder || retainedAttempt != originalAttempt || !extendedExpiry.After(originalExpiry) {
		t.Fatalf("authorized extension changed holder/attempt or did not extend expiry: holder=%s attempt=%d expiry=%v err=%v", retainedHolder, retainedAttempt, extendedExpiry, err)
	}
	if held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentID, time.Now()); err != nil || held != 1 {
		t.Fatalf("current extension changed live quota=%d err=%v", held, err)
	}
	atQuota, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	if err != nil || atQuota == nil || len(atQuota.Jobs) != 0 {
		t.Fatalf("current extended claim lost its quota slot: response=%+v err=%v", atQuota, err)
	}
}
