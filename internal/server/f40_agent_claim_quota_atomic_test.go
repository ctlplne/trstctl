// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

func f40EnqueueQuotaProbes(t *testing.T, h *roleHarness, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		key := fmt.Sprintf("f40-quota-probe-%d", i)
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			_, err := h.srv.outbox.Enqueue(t.Context(), tx, orchestrator.Entry{TenantID: h.tenant, Destination: "revocation.probe", IdempotencyKey: key, Payload: []byte(`{"probe":"` + key + `"}`), RequiredAgentRole: mtls.AgentRoleNetwork})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func f40CheckQuotaRefillAndIndependentAgent(t *testing.T, h *roleHarness, ctx context.Context, first transport.ClaimedJob) {
	t.Helper()
	held, err := h.store.CountLiveAgentClaims(ctx, h.tenant, agentRowID(h.tenant, h.agent), time.Now())
	if err != nil || held != 1 {
		t.Fatalf("quota denominator=%d err=%v", held, err)
	}
	otherName := "f40-independent-agent"
	other := enrollAgentWithRoles(t, h.servedHarness, otherName, h.serverName, []string{mtls.AgentRoleNetwork})
	credentials, err := other.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := transport.Dial(h.channelAddr, credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	independent := transport.NewAgentClient(connection)
	claimed, err := independent.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	if err != nil || claimed == nil || len(claimed.Jobs) != 1 {
		t.Fatalf("one agent's quota blocked another: response=%+v err=%v", claimed, err)
	}
	atQuota, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	if err != nil || atQuota == nil || len(atQuota.Jobs) != 0 {
		t.Fatalf("agent at quota1 got more: response=%+v err=%v", atQuota, err)
	}
	// The stub has no real revocation observation. Its signed malformed executed
	// report is terminally refused by the stock receiver. This proves slot
	// release, never revocation or external execution qualification.
	terminal, err := h.client.ReportJobResult(ctx, h.report(t, first.JobID, first.Attempt, transport.JobOutcomeExecuted, "{}", ""))
	if err != nil || terminal == nil || !terminal.Accepted {
		t.Fatalf("terminal probe refusal: response=%+v err=%v", terminal, err)
	}
	held, err = h.store.CountLiveAgentClaims(ctx, h.tenant, agentRowID(h.tenant, h.agent), time.Now())
	if err != nil || held != 0 {
		t.Fatalf("terminal report retained quota slot=%d err=%v", held, err)
	}
	refill, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
	if err != nil || refill == nil || len(refill.Jobs) != 1 || refill.Jobs[0].JobID == first.JobID || refill.Jobs[0].JobID == claimed.Jobs[0].JobID {
		t.Fatalf("quota did not refill with remaining row: response=%+v err=%v", refill, err)
	}
}

// Pause only this tenant's claim UPDATE. Old Count0 calls both finish before
// either claim commits, then block on distinct rows. The atomic gate returns
// one empty poll while its peer waits. Release either shape before asserting
// quota1, so public f175 compiles and fails the actual product invariant.
func TestF40ConcurrentAgentPollsCannotSpendTheSameQuotaSlot(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = 1 })
	f40EnqueueQuotaProbes(t, h, 3)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	credentials, err := h.identity.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := transport.Dial(h.channelAddr, credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	secondClient := transport.NewAgentClient(connection)
	nonce := uuid.New()
	key := int64(binary.BigEndian.Uint64(nonce[:8]) & 0x7fffffffffffffff)
	name := "f40_claim_gate_" + strings.ReplaceAll(nonce.String(), "-", "")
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
	pollsDone := make(chan struct{}, 2)
	started := 0
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := release(cleanup); err != nil {
			t.Errorf("release exact quota-test advisory holder: %v", err)
		}
		for i := 0; i < started; i++ {
			select {
			case <-pollsDone:
			case <-cleanup.Done():
				t.Error("owned quota poll did not return after cancellation/release")
				i = started
			}
		}
		if err := remove(cleanup); err != nil {
			t.Errorf("remove exact quota-test trigger/function: %v", err)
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
  IF NEW.tenant_id='%s'::uuid AND NEW.claim_attempts>OLD.claim_attempts THEN
   PERFORM pg_advisory_xact_lock(%d);
  END IF;
  RETURN NEW;
 END; $f40$;
 CREATE TRIGGER %s BEFORE UPDATE ON public.outbox FOR EACH ROW EXECUTE FUNCTION %s()`, function, h.tenant, key, trigger, function)
	if _, err := h.store.SystemPool().Exec(ctx, statement); err != nil {
		t.Fatal(err)
	}
	type poll struct {
		response *transport.ClaimJobsResponse
		err      error
	}
	results := make(chan poll, 2)
	start := make(chan struct{})
	for _, client := range []*transport.AgentClient{h.client, secondClient} {
		started++
		go func(client *transport.AgentClient) {
			defer func() { pollsDone <- struct{}{} }()
			<-start
			response, err := client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 1, LeaseSeconds: 120})
			results <- poll{response, err}
		}(client)
	}
	close(start)
	polls := []poll{}
	var blocked []int
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		rows, err := h.store.SystemPool().Query(ctx, `SELECT pid FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid)) ORDER BY pid`, holder)
		if err != nil {
			t.Fatal(err)
		}
		blocked = nil
		for rows.Next() {
			var pid int
			if err := rows.Scan(&pid); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			blocked = append(blocked, pid)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		select {
		case result := <-results:
			polls = append(polls, result)
		default:
		}
		if len(blocked) >= 2 {
			break
		}
		if len(blocked) == 1 && len(polls) == 1 && polls[0].err == nil && polls[0].response != nil && len(polls[0].response.Jobs) == 0 {
			break
		}
		if len(polls) > 0 && (polls[0].err != nil || polls[0].response == nil || len(polls[0].response.Jobs) > 0) {
			t.Fatalf("poll escaped the owned claim barrier: %+v", polls[0])
		}
		select {
		case <-ctx.Done():
			t.Fatalf("did not observe old two-blocked or atomic one-blocked+empty: %v", ctx.Err())
		case <-ticker.C:
		}
	}
	t.Logf("owned quota barrier holder_pid=%d blocked_claim_pids=%v completed_polls=%d", holder, blocked, len(polls))
	if err := release(ctx); err != nil {
		t.Fatal(err)
	}
	for len(polls) < 2 {
		select {
		case result := <-results:
			polls = append(polls, result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := remove(ctx); err != nil {
		t.Fatal(err)
	}
	jobs := []transport.ClaimedJob{}
	positives := 0
	for _, result := range polls {
		if result.err != nil || result.response == nil {
			t.Fatalf("concurrent poll: response=%+v err=%v", result.response, result.err)
		}
		if len(result.response.Jobs) > 0 {
			positives++
		}
		jobs = append(jobs, result.response.Jobs...)
	}
	if len(jobs) > 1 || positives != 1 || len(jobs) != 1 {
		t.Fatalf("two authenticated polls overspent quota1: total_claims=%d positive_polls=%d", len(jobs), positives)
	}
	f40CheckQuotaRefillAndIndependentAgent(t, h, ctx, jobs[0])
}

func TestF40AtomicClaimQuotaRetainsUnlimitedAndTwoSlotPolicies(t *testing.T) {
	for _, quota := range []int{0, 2} {
		t.Run(fmt.Sprintf("quota%d", quota), func(t *testing.T) {
			h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = quota })
			f40EnqueueQuotaProbes(t, h, 3)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			first, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 16, LeaseSeconds: 120})
			expected := 3
			if quota > 0 {
				expected = quota
			}
			if err != nil || first == nil || len(first.Jobs) != expected {
				t.Fatalf("quota%d first claims: response=%+v err=%v", quota, first, err)
			}
			next, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 16, LeaseSeconds: 120})
			if err != nil || next == nil || len(next.Jobs) != 0 {
				t.Fatalf("quota%d repeated claims: response=%+v err=%v", quota, next, err)
			}
			if quota == 2 {
				closed, err := h.client.ReportJobResult(ctx, h.report(t, first.Jobs[0].JobID, first.Jobs[0].Attempt, transport.JobOutcomeExecuted, "{}", ""))
				if err != nil || closed == nil || !closed.Accepted {
					t.Fatalf("terminal signed stub refusal: response=%+v err=%v", closed, err)
				}
				refill, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"revocation.probe"}, Limit: 16, LeaseSeconds: 120})
				if err != nil || refill == nil || len(refill.Jobs) != 1 || refill.Jobs[0].JobID == first.Jobs[0].JobID || refill.Jobs[0].JobID == first.Jobs[1].JobID {
					t.Fatalf("quota2 refill: response=%+v err=%v", refill, err)
				}
			}
		})
	}
}
