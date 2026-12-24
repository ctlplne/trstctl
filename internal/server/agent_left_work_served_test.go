// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The jobs that an agent holds end when the agent leaves, and a person can end one by hand. Neither
// offers the job again, because its effect may have happened.
func TestServedAgentThatLeavesEndsItsClaimedJobs(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, relay.KindEndpointContain)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "left-test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	queue := func(key string) int64 {
		t.Helper()
		intent := relay.ContainmentIntent{TargetID: uuid.NewString(), TargetRevision: uuid.NewString(),
			IdentityID: uuid.NewString(), ExpectedFingerprint: strings.Repeat("a", 64), RequiredAgentID: agentRowID(h.tenant, h.agent)}
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_role, required_agent_id)
				VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, h.tenant, relay.KindEndpointContain, payload, key, mtls.AgentRoleHost,
				intent.RequiredAgentID).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	state := func(id int64) (status, reason string) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT status, coalesce(last_error, '') FROM outbox WHERE tenant_id = $1 AND id = $2`, h.tenant, id).Scan(&status, &reason)
		}); err != nil {
			t.Fatal(err)
		}
		return status, reason
	}
	first, second := queue("contain:left-1"), queue("contain:left-2")
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointContain}, Limit: 2, LeaseSeconds: 600})
	if err != nil || len(claimed.Jobs) != 2 {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	// While the agent may still run the job, nobody ends it.
	if _, err := h.srv.orch.EndAgentJob(ctx, h.tenant, agentRowID(h.tenant, h.agent), agentWireJobID(h.tenant, first), "too early"); !errors.Is(err, orchestrator.ErrAgentJobLive) {
		t.Fatalf("end a job within its lease = %v, want it refused", err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET claim_expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND id = $2`, h.tenant, first)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The agent's page lists both jobs: the one whose lease ended can be ended, the other cannot yet.
	held, err := h.store.HeldAgentJobs(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	listed := held[agentRowID(h.tenant, h.agent)]
	if len(listed) != 2 || listed[0].AgentHold.Row != first || listed[0].AgentHold.Live || listed[1].AgentHold.Row != second || !listed[1].AgentHold.Live {
		t.Fatalf("held jobs of the agent = %+v, want the first ended-lease and the second live", listed)
	}
	// A person ends one of the two.
	if _, err := h.srv.orch.EndAgentJob(ctx, h.tenant, agentRowID(h.tenant, h.agent), agentWireJobID(h.tenant, first), "the host was rebuilt"); err != nil {
		t.Fatalf("end by hand: %v", err)
	}
	if status, reason := state(first); status != "failed" || reason != "ended_by_operator" {
		t.Fatalf("job ended by hand: %q %q", status, reason)
	}
	if _, err := h.srv.orch.EndAgentJob(ctx, h.tenant, agentRowID(h.tenant, h.agent), agentWireJobID(h.tenant, first), "again"); err == nil {
		t.Fatal("a job that already ended was ended twice")
	}
	if _, err := h.srv.orch.EndAgentJob(ctx, h.tenant, agentRowID(h.tenant, h.agent), agentWireJobID(h.tenant, second), " "); err == nil {
		t.Fatal("a job was ended without a reason")
	}
	// Its certificate is revoked: a renewal waits for the agent that enrolls again under the
	// name, and everything else ends.
	var renewal int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_role, required_agent_id, claimed_by_agent_id, claim_expires_at, claim_attempts)
			VALUES ($1, 'endpoint.renew', '{}', 'renew:left', $2, $3, $3, now() + interval '10 minutes', 1) RETURNING id`, h.tenant, mtls.AgentRoleHost, agentRowID(h.tenant, h.agent)).Scan(&renewal)
	}); err != nil {
		t.Fatal(err)
	}
	third := queue("contain:left-3")
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET claimed_by_agent_id = $3, claim_expires_at = now(), claim_attempts = 1 WHERE tenant_id = $1 AND id = $2`,
			h.tenant, third, agentRowID(h.tenant, h.agent)); err != nil {
			return err
		}
		return h.store.EndAgentClaimedJobsTx(ctx, tx, h.tenant, agentRowID(h.tenant, h.agent), "test", true, time.Now(), func(jobs int) error {
			if jobs != 2 {
				t.Errorf("%d jobs end with the certificate, want the 2 that are no renewal", jobs)
			}
			return errors.New("not now")
		})
	}); err == nil || err.Error() != "not now" {
		t.Fatalf("jobs end only after the record of it: %v", err)
	}
	if status, _ := state(renewal); status != "pending" {
		t.Fatalf("the renewal is %q, want it kept", status)
	}
	// The agent leaves: every job that it holds ends.
	if _, err := h.srv.orch.OffboardAgent(ctx, h.tenant, agentRowID(h.tenant, h.agent), "retired"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{second, renewal} {
		if status, reason := state(id); status != "failed" || reason != "agent_left" {
			t.Fatalf("job of the agent that left: %q %q", status, reason)
		}
	}
}

// An agent that set aside a report that the control plane kept refusing says so in its heartbeat. The
// job it belongs to ends, with one alert, so that it is not offered again and run a second time.
func TestServedHeartbeatOfASetAsideReportEndsItsJob(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, relay.KindEndpointContain)
	intent := relay.ContainmentIntent{TargetID: uuid.NewString(), TargetRevision: uuid.NewString(),
		IdentityID: uuid.NewString(), ExpectedFingerprint: strings.Repeat("b", 64), RequiredAgentID: agentRowID(h.tenant, h.agent)}
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_role, required_agent_id)
			VALUES ($1, $2, $3, 'contain:set-aside', $4, $5) RETURNING id`, h.tenant, relay.KindEndpointContain, payload, mtls.AgentRoleHost,
			intent.RequiredAgentID).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointContain}, Limit: 1, LeaseSeconds: 600})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	job := claimed.Jobs[0]
	beat := &transport.HeartbeatRequest{AgentID: h.agent, Version: "set-aside-test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "set-aside-test", Kinds: []transport.ExecutorKind{},
			SetAsideReport: &transport.ReportSetAside{JobID: job.JobID, Attempt: job.Attempt, AtUnix: 1, File: "set-aside-1.state"}}}
	for range 2 { // the notice stays in every later heartbeat
		if _, err := h.client.Heartbeat(ctx, beat); err != nil {
			t.Fatal(err)
		}
	}
	var status, reason string
	var alerts int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT status, coalesce(last_error, '') FROM outbox WHERE tenant_id = $1 AND id = $2`, h.tenant, id).Scan(&status, &reason); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = 'notification.agent_job'`, h.tenant).Scan(&alerts)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || reason != jobReportSetAside || alerts != 1 {
		t.Fatalf("status=%q reason=%q alerts=%d; want failed, %q, 1", status, reason, alerts, jobReportSetAside)
	}
}
