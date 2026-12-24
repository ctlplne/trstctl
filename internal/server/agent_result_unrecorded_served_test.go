// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// A host that reports a stop whose queued receipt is gone sends the same
// report for ever, and claims no other work until it is taken. The job ends
// with a closed reason, the signed report is kept, one alert is raised, and the
// report is accepted.
func TestServedUnrecordableContainmentResultEndsTheJobAndLetsTheAgentGoOn(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, relay.KindEndpointContain)
	intent := relay.ContainmentIntent{
		TargetID: uuid.NewString(), TargetRevision: uuid.NewString(),
		IdentityID: uuid.NewString(), ExpectedFingerprint: strings.Repeat("a", 64),
		RequiredAgentID: agentRowID(h.tenant, h.agent),
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	var jobID int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_role, required_agent_id)
			 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			h.tenant, relay.KindEndpointContain, payload, "contain:no-receipt", mtls.AgentRoleHost,
			intent.RequiredAgentID).Scan(&jobID)
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointContain}, Limit: 1})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	job := claimed.Jobs[0]
	before := transport.ProbeTranscript{Address: "127.0.0.1:443", ServerName: "qa-host",
		Vantage: transport.VantageLocal, ExpectedFingerprint: intent.ExpectedFingerprint,
		ObservedFingerprint: intent.ExpectedFingerprint, Reached: true, ObservedAtUnix: time.Now().Unix()}
	after := before
	after.ObservedAtUnix++
	report := relay.ContainmentReport{
		TargetID: intent.TargetID, TargetRevision: intent.TargetRevision,
		IdentityID: intent.IdentityID, ExpectedFingerprint: intent.ExpectedFingerprint,
		Action: "stop-apache", State: relay.ContainmentFailed,
		Before: before, After: []transport.ProbeTranscript{after, after},
	}
	detail, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	send := func() (*transport.ReportJobResultResponse, error) {
		return h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt,
			transport.JobOutcomeExecuted, string(detail), report.Digest()))
	}
	// A read model that is a moment behind lacks the row too, so the host is asked to repeat first.
	if result, err := send(); err == nil {
		t.Fatalf("the first report was answered with %+v; want it refused for now", result)
	}
	service := h.srv.agentSvc.(*bulkheadedAgentService).next.(*agentService)
	service.refusals.mu.Lock()
	for key := range service.refusals.since {
		service.refusals.since[key] = time.Now().Add(-resultRecordGrace)
	}
	service.refusals.mu.Unlock()
	result, err := send()
	if err != nil || !result.Accepted {
		t.Fatalf("report whose receipt row is missing: %+v %v; want accepted so that the agent goes on", result, err)
	}
	var state, reason string
	var receipts, alerts int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT status, last_error FROM outbox WHERE tenant_id=$1 AND id=$2`,
			h.tenant, jobID).Scan(&state, &reason); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM agent_job_receipts WHERE tenant_id=$1 AND job_id=$2`,
			h.tenant, jobID).Scan(&receipts); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination=$2`,
			h.tenant, notify.DestinationAgentJob).Scan(&alerts)
	}); err != nil {
		t.Fatal(err)
	}
	if state != "failed" || reason != jobResultNotRecorded || receipts != 1 || alerts != 1 {
		t.Fatalf("job state=%q reason=%q receipts=%d alerts=%d; want failed, %q, 1, 1", state, reason, receipts, alerts, jobResultNotRecorded)
	}
	if again, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointContain}, Limit: 1}); err != nil || len(again.Jobs) != 0 {
		t.Fatalf("the ended job was offered again: %+v %v", again, err)
	}
}

// Only a cause that no repetition repairs ends a job. Everything else, also what nobody
// foresaw, leaves the host's report to be sent again.
func TestOnlyAFinalCauseEndsAJob(t *testing.T) {
	for name, tc := range map[string]struct {
		err   error
		final bool
	}{
		"missing row":        {fmt.Errorf("record failed endpoint containment: %w", pgx.ErrNoRows), true},
		"conflict":           {store.ErrIdempotencyConflict, true},
		"unique conflict":    {&pgconn.PgError{Code: "23505"}, true},
		"a value that fails": {&pgconn.PgError{Code: "22P02"}, true},
		"refused by a check": {status.Error(codes.FailedPrecondition, "no"), true},
		"unknown":            {errors.New("nats: timeout"), false},
		"wrapped unknown":    {status.Error(codes.Internal, "append event: nats: no response from stream"), false},
		"database down":      {&net.OpError{Op: "dial", Err: errors.New("connection refused")}, false},
		"serialization":      {&pgconn.PgError{Code: "40001"}, false},
		"cancelled":          {errors.Join(pgx.ErrNoRows, context.Canceled), false},
	} {
		if got := reportCanNeverBeRecorded(tc.err); got != tc.final {
			t.Errorf("%s: final = %t, want %t", name, got, tc.final)
		}
	}
	var refusals refusedReports
	start := time.Unix(1_800_000_000, 0)
	if got := refusals.refused("a", start); got != 0 {
		t.Errorf("the first refusal has lasted %s", got)
	}
	if got := refusals.refused("a", start.Add(3*time.Minute)); got != 3*time.Minute {
		t.Errorf("the refusal has lasted %s, want 3m", got)
	}
	if got := refusals.refused("b", start.Add(3*time.Hour)); got != 0 || len(refusals.since) != 1 {
		t.Errorf("another report has been refused for %s, %d remembered; want none and one", got, len(refusals.since))
	}
}
