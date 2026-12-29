// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// jobResultNotRecorded is the closed reason of a job whose signed report this
// control plane can never record. It is shown as the job's end state.
const jobResultNotRecorded = "result_not_recorded"

// resultRecordGrace is how long the same report is refused before a cause that no repetition
// repairs ends the job. A read model that is a moment behind, or that is being rebuilt, lacks the
// same rows as one that lost them.
const resultRecordGrace = 2 * time.Minute

// reportCanNeverBeRecorded says that the same report will be refused again whenever it is sent:
// a row that it belongs to is gone, it conflicts with what is recorded, or its values do not fit.
// Any other cause, known or not, may pass, and the host sends the report again. An agent sets
// a report that is refused for too long aside by itself, so an unknown cause does not stop it.
func reportCanNeverBeRecorded(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, store.ErrIdempotencyConflict) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && len(pgErr.Code) == 5 {
		// Data exceptions and violated constraints.
		return pgErr.Code[:2] == "22" || pgErr.Code[:2] == "23"
	}
	if s, ok := status.FromError(err); ok {
		switch s.Code() {
		case codes.InvalidArgument, codes.FailedPrecondition, codes.NotFound, codes.AlreadyExists:
			return true
		}
	}
	return false
}

// lifecycleUndecided says that the lifecycle gave no answer about a finished host job: the database
// rolled the change back in favor of another one, was busy or away, or the event log did not take
// it. That is no refusal. The agent keeps its signed report and sends it again, and the state is
// read again then, so a change that did arrive is not made twice.
func lifecycleUndecided(err error) bool {
	for _, passing := range []error{
		context.Canceled, context.DeadlineExceeded,
		store.ErrRestoreInProgress, store.ErrPrivacyHistoryOperationActive,
		events.ErrPublish, events.ErrStorageFull, events.ErrAppendAdmissionUnavailable,
		events.ErrGenerationChanged, events.ErrTenantIndexBehind, events.ErrEventIDIndexBehind,
		// The organization was busy: its events or its service were held for
		// another change. Refusing the report here would end a job whose work
		// is done and leave the site at Issued.
		eventprotect.ErrTenantAdmissionInUse, store.ErrTenantServiceBusy,
	} {
		if errors.Is(err, passing) {
			return true
		}
	}
	return store.IsTransactionRollback(err) || store.IsBusy(err) || store.IsUnavailable(err) || events.IsBrokerUnavailable(err)
}

// refusedReports remembers since when each report is refused, on this replica only: an agent keeps
// its connection, and one that changes the replica waits once more.
type refusedReports struct {
	mu    sync.Mutex
	since map[string]time.Time
}

// refused notes a refusal and returns for how long the same report has been refused.
func (r *refusedReports) refused(key string, now time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.since == nil {
		r.since = map[string]time.Time{}
	}
	for known, since := range r.since {
		if now.Sub(since) > time.Hour {
			delete(r.since, known)
		}
	}
	since, ok := r.since[key]
	if !ok {
		r.since[key] = now
		return 0
	}
	return now.Sub(since)
}

func (r *refusedReports) forget(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.since, key)
}

// resultNotRecorded answers a report that failed with cause. A cause that may
// pass stays an error, so the host repeats the report. One that no repetition
// repairs ends the job after resultRecordGrace: with a closed reason, the signed
// report kept as evidence, one alert, and the report accepted, so that the
// agent goes on with other work. The effect on the host has already happened, so
// the job is never offered again.
func (a *agentService) resultNotRecorded(ctx context.Context, info mtls.PeerCertInfo, agentID string,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest, now time.Time,
	cause error, step string) (*transport.ReportJobResultResponse, error) {
	refusal := info.TenantID + "\x00" + strconv.FormatInt(req.JobID, 10) + "\x00" + strconv.Itoa(req.Attempt)
	if !reportCanNeverBeRecorded(cause) || a.refusals.refused(refusal, now) < a.recordGrace {
		if _, coded := status.FromError(cause); coded {
			return nil, cause
		}
		return nil, status.Errorf(codes.Internal, "%s: %v", step, cause)
	}
	a.refusals.forget(refusal)
	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed job receipt could not be stored; retry the same report")
	}
	ok, err := a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, req.JobID, req.Attempt, jobResultNotRecorded, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "end job whose result could not be recorded: %v", err)
	}
	if !ok {
		return &transport.ReportJobResultResponse{Accepted: false}, nil
	}
	failed := map[string]any{"agent": info.CommonName, "job_id": req.JobID, "detail": jobResultNotRecorded,
		"outcome": strings.TrimSpace(req.Outcome)}
	a.attachJobReceipt(failed, info, req)
	a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.failed", failed)
	if a.logger != nil {
		a.logger.Warn("the result of an agent job could not be recorded; the job was ended and its signed report kept",
			slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.String("kind", claim.Destination),
			slog.Int64("job_id", req.JobID), slog.Int("attempt", req.Attempt), slog.String("step", step),
			slog.Bool("missing_row", errors.Is(cause, pgx.ErrNoRows)), slog.String("cause", cause.Error()))
	}
	detail := "Agent " + info.CommonName + " finished a " + claim.Destination + " job, but the control plane could not record its result. " +
		"The job is ended and the signed report is kept. The agent goes on with other work. " +
		"Check the target by hand and start the action again if it is still needed."
	if err := a.enqueueAgentJobAlert(ctx, info, "agent-result-not-recorded:"+strconv.FormatInt(req.JobID, 10), detail); err != nil && a.logger != nil {
		a.logger.Warn("the alert for an unrecorded agent job result could not be queued",
			slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.String("error", err.Error()))
	}
	return &transport.ReportJobResultResponse{Accepted: true}, nil
}

// enqueueAgentJobAlert raises one alert under key. The text holds only values
// this control plane chose, never anything the host sent.
func (a *agentService) enqueueAgentJobAlert(ctx context.Context, info mtls.PeerCertInfo, key, detail string) error {
	if a.outbox == nil || a.store == nil {
		return nil
	}
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindAgentResultNotRecorded, TenantID: info.TenantID, OperationID: key,
		Subject: info.CommonName, Severity: notify.AlertSeverityWarning, Detail: detail,
	})
	if err != nil {
		return err
	}
	return a.store.WithTenant(ctx, info.TenantID, func(tx pgx.Tx) error {
		_, err := a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: info.TenantID, Destination: notify.DestinationAgentJob, IdempotencyKey: key, Payload: payload})
		return err
	})
}

// jobReportSetAside is the closed reason of a job whose report the agent set aside.
const jobReportSetAside = "report_set_aside"

// endSetAsideReport ends the job whose report an agent set aside, because the
// control plane kept refusing it. Without this the job would stay claimed until
// its lease ran out and then be offered again, which would run an effect that
// has already happened. Only a job that this agent holds at that attempt ends.
func (a *agentService) endSetAsideReport(ctx context.Context, info mtls.PeerCertInfo, agentID string, notice *transport.ReportSetAside) {
	if notice == nil || a.store == nil {
		return
	}
	row, ok := tenantview.UnmaskID(info.TenantID, tenantview.OutboxID, notice.JobID)
	if !ok || row <= 0 {
		return
	}
	ended, err := a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, row, notice.Attempt, jobReportSetAside, time.Now().UTC())
	if err != nil || !ended {
		return
	}
	a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.ended", map[string]any{
		"agent": info.CommonName, "job_id": row, "reason": jobReportSetAside})
	if a.logger != nil {
		a.logger.Warn("an agent set aside the report of a job that this control plane kept refusing; the job was ended",
			slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.Int64("job_id", row))
	}
	detail := "Agent " + info.CommonName + " set aside the report of a job because the control plane kept refusing it. " +
		"The job is ended and the report stays on the host. The agent goes on with other work. " +
		"Check the target by hand and start the action again if it is still needed."
	if err := a.enqueueAgentJobAlert(ctx, info, "agent-report-set-aside:"+strconv.FormatInt(row, 10), detail); err != nil && a.logger != nil {
		a.logger.Warn("the alert for a set-aside agent report could not be queued",
			slog.String("tenant_id", info.TenantID), slog.Int64("job_id", row), slog.String("error", err.Error()))
	}
}
