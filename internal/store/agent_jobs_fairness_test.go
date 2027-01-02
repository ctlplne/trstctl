// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// These are real PostgreSQL claim tests. Completion below is a fixture marker,
// not certificate issuance, deployment or an expiry-proof shortcut.
func seedReadyTurnJob(t *testing.T, st *store.Store, tenantID, owner, kind, lane, key string, created time.Time) int64 {
	t.Helper()
	var id int64
	var assigned *string
	role := ""
	if owner != "" {
		assigned, role = &owner, "host"
	}
	if err := st.WithTenant(t.Context(), tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `INSERT INTO outbox
		 (tenant_id,destination,payload,idempotency_key,effect_lane,required_agent_role,required_agent_id,created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tenantID, kind, []byte(`{}`), key, lane, role, assigned, created).Scan(&id)
	}); err != nil {
		t.Fatalf("seed ready turn: %v", err)
	}
	return id
}

func finishReadyTurnFixture(t *testing.T, st *store.Store, tenantID, owner string, job store.AgentJob, at time.Time) {
	t.Helper()
	if err := st.WithTenant(t.Context(), tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(t.Context(), `UPDATE outbox SET claim_completed_at=$5
		 WHERE tenant_id=$1 AND id=$2 AND claimed_by_agent_id=$3::uuid
		 AND claim_attempts=$4 AND claim_expires_at>$5 AND claim_completed_at IS NULL`,
			tenantID, job.ID, owner, job.ClaimAttempts, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("fixture did not complete its exact live claim")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentJobReadyTurnsKeepHealthyRenewalsMoving(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	st, tenantID := newStore(t), tenantA
	seedAgentJobTenant(t, t.Context(), st, tenantID)
	const owner = "f1900000-0000-4000-8000-000000000001"
	const other = "f1900000-0000-4000-8000-000000000002"
	const kind = "endpoint.renew"
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	failed := map[int64]int{}
	lastFailureTurn := map[int64]int{}
	for i := 0; i < 4; i++ {
		key := fmt.Sprintf("ready-turn-failure-%d", i)
		id := seedReadyTurnJob(t, st, tenantID, owner, kind, key, key, base.Add(-time.Hour))
		failed[id] = 0
		lastFailureTurn[id] = -1
	}
	for _, denied := range []struct {
		agent string
		roles []string
	}{{other, []string{"host"}}, {owner, []string{"network"}}} {
		jobs, err := st.ClaimAgentJobs(t.Context(), tenantID, denied.agent, []string{kind}, denied.roles, 4, time.Minute, base)
		if err != nil || len(jobs) != 0 {
			t.Fatalf("assignment/role guard changed: jobs=%+v err=%v", jobs, err)
		}
	}
	initial, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{kind}, []string{"host"}, 4, time.Minute, base)
	if err != nil || len(initial) != 4 {
		t.Fatalf("initial failures: jobs=%+v err=%v", initial, err)
	}
	for _, job := range initial {
		failed[job.ID]++
		if ok, err := st.ReleaseAgentJob(t.Context(), tenantID, owner, job.ID, job.ClaimAttempts, "failed", base); err != nil || !ok {
			t.Fatalf("release initial failure: ok=%v err=%v", ok, err)
		}
	}
	if early, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{kind}, []string{"host"}, 4, time.Minute, base); err != nil || len(early) != 0 {
		t.Fatalf("backoff was bypassed: jobs=%+v err=%v", early, err)
	}
	healthy := map[int64]bool{}
	for i := 0; i < 9; i++ {
		key := fmt.Sprintf("ready-turn-healthy-%d", i)
		id := seedReadyTurnJob(t, st, tenantID, owner, kind, key, key, base.Add(-30*time.Second))
		healthy[id] = false
	}
	later := map[int64]bool{}
	laterQueuedTurn := map[int64]int{}
	for turn := 0; turn < 60; turn++ {
		// Logical time avoids sleeps and exceeds the unchanged maximum backoff.
		// Later work keeps arriving while all four failures remain pending.
		now := base.Add(time.Duration(turn+1) * 2 * time.Minute)
		if turn%2 == 0 {
			key := fmt.Sprintf("ready-turn-later-%d", turn)
			id := seedReadyTurnJob(t, st, tenantID, owner, kind, key, key, now)
			later[id] = false
			laterQueuedTurn[id] = turn
		}
		for id, done := range later {
			if !done && turn-laterQueuedTurn[id] > 18 {
				t.Fatalf("later job %d waited more than 18 service turns", id)
			}
		}
		for id, last := range lastFailureTurn {
			if turn-last > 18 {
				t.Fatalf("retry %d waited more than 18 service turns", id)
			}
		}
		jobs, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{kind}, []string{"host"}, 1, time.Minute, now)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("turn %d: jobs=%+v err=%v", turn, jobs, err)
		}
		job := jobs[0]
		if turn < len(healthy) {
			if _, waiting := healthy[job.ID]; !waiting {
				t.Fatalf("turn %d gave job %d another turn before a waiting healthy renewal", turn, job.ID)
			}
		}
		if _, retry := failed[job.ID]; retry {
			failed[job.ID]++
			lastFailureTurn[job.ID] = turn
			if ok, err := st.ReleaseAgentJob(t.Context(), tenantID, owner, job.ID, job.ClaimAttempts, "failed", now); err != nil || !ok {
				t.Fatalf("release ongoing failure: ok=%v err=%v", ok, err)
			}
			continue
		}
		if done, initial := healthy[job.ID]; initial {
			if done {
				t.Fatal("a completed healthy renewal was reclaimed")
			}
			healthy[job.ID] = true
		} else if done, arrived := later[job.ID]; arrived {
			if done {
				t.Fatal("completed later work was reclaimed")
			}
			later[job.ID] = true
		} else {
			t.Fatalf("unexpected job %d", job.ID)
		}
		finishReadyTurnFixture(t, st, tenantID, owner, job, now)
	}
	for id, done := range healthy {
		if !done {
			t.Errorf("healthy renewal %d never got a turn", id)
		}
	}
	for id, attempts := range failed {
		if attempts < 3 {
			t.Errorf("retry %d starved under later arrivals: attempts=%d", id, attempts)
		}
	}
	completedLater := 0
	for _, done := range later {
		if done {
			completedLater++
		}
	}
	if completedLater < len(later)-10 {
		t.Errorf("later work starved: completed=%d", completedLater)
	}
	if err := st.WithTenant(t.Context(), tenantID, func(tx pgx.Tx) error {
		var pending int
		if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM outbox
		 WHERE tenant_id=$1 AND idempotency_key LIKE 'ready-turn-failure-%'
		 AND status='pending' AND claim_completed_at IS NULL AND claimed_by_agent_id IS NULL`, tenantID).Scan(&pending); err != nil {
			return err
		}
		if pending != 4 {
			return fmt.Errorf("failures were cancelled or lost instead of remaining retryable: %d", pending)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentJobReadyTurnsSurviveLeaseReclamation(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	st, tenantID := newStore(t), tenantA
	seedAgentJobTenant(t, t.Context(), st, tenantID)
	const owner = "f1900000-0000-4000-8000-000000000003"
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	old := seedReadyTurnJob(t, st, tenantID, "", jobDeploy, "ready-expired", "ready-expired", base.Add(-time.Hour))
	first, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{jobDeploy}, nil, 1, 30*time.Second, base)
	if err != nil || len(first) != 1 || first[0].ID != old {
		t.Fatalf("initial claim: jobs=%+v err=%v", first, err)
	}
	healthy := seedReadyTurnJob(t, st, tenantID, "", jobDeploy, "ready-after-expiry", "ready-after-expiry", base.Add(-time.Minute))
	after := base.Add(time.Minute)
	if freed, err := st.ReclaimExpiredAgentJobs(t.Context(), after); err != nil || freed != 1 {
		t.Fatalf("reclaim: freed=%d err=%v", freed, err)
	}
	next, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{jobDeploy}, nil, 1, time.Minute, after)
	if err != nil || len(next) != 1 || next[0].ID != healthy {
		t.Fatalf("expired claim reset its fair turn and overtook waiting work: jobs=%+v err=%v", next, err)
	}
	finishReadyTurnFixture(t, st, tenantID, owner, next[0], after)
	retry, err := st.ClaimAgentJobs(t.Context(), tenantID, owner, []string{jobDeploy}, nil, 1, time.Minute, after)
	if err != nil || len(retry) != 1 || retry[0].ID != old || retry[0].ClaimAttempts != 2 {
		t.Fatalf("expired retry was lost: jobs=%+v err=%v", retry, err)
	}
}

func TestAgentJobReadyTurnsKeepLaneHeadsAndTenantIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	st := newStore(t)
	seedAgentJobTenant(t, t.Context(), st, tenantA)
	seedAgentJobTenant(t, t.Context(), st, tenantB)
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	head := seedReadyTurnJob(t, st, tenantA, "", jobDeploy, "ready-shared", "ready-shared-head", base.Add(-time.Minute))
	child := seedReadyTurnJob(t, st, tenantA, "", jobDeploy, "ready-shared", "ready-shared-child", base.Add(-time.Hour))
	independent := seedReadyTurnJob(t, st, tenantA, "", jobDeploy, "ready-independent", "ready-independent", base.Add(-30*time.Second))
	foreign := seedReadyTurnJob(t, st, tenantB, "", jobDeploy, "ready-foreign", "ready-foreign", base.Add(-24*time.Hour))
	type claimResult struct {
		agent string
		jobs  []store.AgentJob
		err   error
	}
	start, results := make(chan struct{}), make(chan claimResult, 2)
	for _, agent := range []string{"f1900000-0000-4000-8000-000000000004", "f1900000-0000-4000-8000-000000000005"} {
		go func(agent string) {
			<-start
			jobs, err := st.ClaimAgentJobs(t.Context(), tenantA, agent, []string{jobDeploy}, nil, 1, time.Minute, base)
			results <- claimResult{agent: agent, jobs: jobs, err: err}
		}(agent)
	}
	close(start)
	owners := map[int64]claimResult{}
	firstResult, secondResult := <-results, <-results
	for _, result := range []claimResult{firstResult, secondResult} {
		if result.err != nil || len(result.jobs) != 1 {
			t.Fatalf("concurrent claim: jobs=%+v err=%v", result.jobs, result.err)
		}
		id := result.jobs[0].ID
		if id != head && id != independent {
			t.Fatalf("dependent or foreign job bypassed its guard: %d", id)
		}
		if _, duplicate := owners[id]; duplicate {
			t.Fatalf("two agents claimed job %d", id)
		}
		owners[id] = result
	}
	const third = "f1900000-0000-4000-8000-000000000006"
	if jobs, err := st.ClaimAgentJobs(t.Context(), tenantA, third, []string{jobDeploy}, nil, 1, time.Minute, base); err != nil || len(jobs) != 0 {
		t.Fatalf("held lane admitted its child: jobs=%+v err=%v", jobs, err)
	}
	result := owners[head]
	finishReadyTurnFixture(t, st, tenantA, result.agent, result.jobs[0], base)
	jobs, err := st.ClaimAgentJobs(t.Context(), tenantA, third, []string{jobDeploy}, nil, 1, time.Minute, base)
	if err != nil || len(jobs) != 1 || jobs[0].ID != child {
		t.Fatalf("completed lane head did not release its next job: jobs=%+v err=%v", jobs, err)
	}
	otherTenant, err := st.ClaimAgentJobs(t.Context(), tenantB, third, []string{jobDeploy}, nil, 1, time.Minute, base)
	if err != nil || len(otherTenant) != 1 || otherTenant[0].ID != foreign {
		t.Fatalf("foreign tenant work was lost: jobs=%+v err=%v", otherTenant, err)
	}
}
