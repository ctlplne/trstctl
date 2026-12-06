// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

type complianceReportRunResponse struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	ScheduleID      string     `json:"schedule_id"`
	DueAt           time.Time  `json:"due_at"`
	Framework       string     `json:"framework"`
	ReportType      string     `json:"report_type"`
	Status          string     `json:"status"`
	RetryGeneration int        `json:"retry_generation"`
	Attempt         int        `json:"attempt"`
	NextAttemptAt   *time.Time `json:"next_attempt_at,omitempty"`
	ErrorCode       string     `json:"error_code,omitempty"`
	ArtifactRef     string     `json:"artifact_ref,omitempty"`
	ArtifactDigest  string     `json:"artifact_digest,omitempty"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
	// Dispatch is what a completed run announced beyond the archive (A103).
	Dispatch *store.ComplianceReportRunDispatch `json:"dispatch,omitempty"`
	// LegalHold is a person's hold on the report (A206); ArtifactExpiredAt is
	// when the report retention removed it.
	LegalHold         *complianceReportLegalHoldResponse `json:"legal_hold,omitempty"`
	ArtifactExpiredAt *time.Time                         `json:"artifact_expired_at,omitempty"`
	// ArtifactRemovalDeferredUntil is until when the archive's S3 Object Lock
	// keeps the report from the report retention (A208).
	ArtifactRemovalDeferredUntil *time.Time `json:"artifact_removal_deferred_until,omitempty"`
	// ArtifactRemovalFailure is why the queued removal of the report keeps
	// failing (A206-L1).
	ArtifactRemovalFailure *complianceReportRemovalFailureResponse `json:"artifact_removal_failure,omitempty"`
	EventSequence          uint64                                  `json:"event_sequence"`
	CreatedAt              time.Time                               `json:"created_at"`
	UpdatedAt              time.Time                               `json:"updated_at"`
}

// complianceReportRemovalFailureResponse is the last failed attempt of a
// run's queued report removal. Reason is refused (the archive refused the
// delete), kept (it acknowledged the delete but still has the report),
// unconfirmed (it could not be read to confirm the report is gone), timeout,
// or failed (any other failure).
type complianceReportRemovalFailureResponse struct {
	Reason        string     `json:"reason"`
	Attempts      int        `json:"attempts"`
	Retrying      bool       `json:"retrying"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
}

func toComplianceReportRemovalFailure(f store.ComplianceReportRemovalFailure) *complianceReportRemovalFailureResponse {
	out := &complianceReportRemovalFailureResponse{Reason: "failed", Attempts: f.Attempts, Retrying: f.Retrying}
	switch f.Class {
	case "report_removal_refused":
		out.Reason = "refused"
	case "report_removal_kept":
		out.Reason = "kept"
	case "report_removal_unconfirmed":
		out.Reason = "unconfirmed"
	case "external_delivery_timeout":
		out.Reason = "timeout"
	}
	if f.Retrying && !f.NextAttemptAt.IsZero() {
		next := f.NextAttemptAt
		out.NextAttemptAt = &next
	}
	return out
}

func toComplianceReportRunResponse(run store.ComplianceReportRun) complianceReportRunResponse {
	out := complianceReportRunResponse{
		ID: run.ID, TenantID: run.TenantID, ScheduleID: run.ScheduleID,
		DueAt: run.DueAt, Framework: run.Framework, ReportType: run.ReportType,
		Status: run.Status, RetryGeneration: run.RetryGeneration, Attempt: run.Attempt,
		ErrorCode: run.ErrorCode, ArtifactRef: run.ArtifactRef, ArtifactDigest: run.ArtifactDigest,
		Dispatch: run.Dispatch, EventSequence: tenantview.Mask(run.TenantID, tenantview.StreamPosition, run.EventSequence), CreatedAt: run.CreatedAt, UpdatedAt: run.UpdatedAt,
	}
	if !run.NextAttemptAt.IsZero() {
		next := run.NextAttemptAt
		out.NextAttemptAt = &next
	}
	if !run.CompletedAt.IsZero() {
		completed := run.CompletedAt
		out.CompletedAt = &completed
	}
	if run.Retention.LegalHoldAt != nil {
		out.LegalHold = &complianceReportLegalHoldResponse{
			Reason: run.Retention.LegalHoldReason, By: run.Retention.LegalHoldBy, At: *run.Retention.LegalHoldAt,
		}
	}
	out.ArtifactExpiredAt = run.Retention.ArtifactExpiredAt
	if run.Retention.ArtifactExpiredAt == nil {
		out.ArtifactRemovalDeferredUntil = run.Retention.StorageLockedUntil
	}
	return out
}

type complianceReportLegalHoldResponse struct {
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	// Storage is the hold on the report's object in the bucket (A208).
	Storage *archiveStorageHoldStatus `json:"storage,omitempty"`
}

func reportPathUUID(r *http.Request) (string, error) {
	id := strings.TrimSpace(r.PathValue("id"))
	parsed, err := googleuuid.Parse(id)
	if err != nil || parsed == googleuuid.Nil || parsed.String() != id {
		return "", errStatus(http.StatusBadRequest, "report id must be a canonical non-zero UUID")
	}
	return id, nil
}

func (a *API) listComplianceReportRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	scheduleID, err := reportPathUUID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if _, err := a.store.GetComplianceReportSchedule(r.Context(), tenantID, scheduleID); err != nil {
		a.writeError(w, complianceReportNotFound(err, "compliance report schedule not found"))
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	var before time.Time
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err == nil {
			before, err = time.Parse(time.RFC3339Nano, string(decoded))
		}
		if err != nil || before.IsZero() {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid report-run cursor"))
			return
		}
	}
	runs, err := a.store.ListComplianceReportRunsPage(r.Context(), tenantID, scheduleID, before, limit+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	hasMore := len(runs) > limit
	if hasMore {
		runs = runs[:limit]
	}
	items, err := a.complianceReportRunResponses(r.Context(), tenantID, runs...)
	if err != nil {
		a.writeError(w, err)
		return
	}
	next := ""
	if hasMore {
		next = base64.RawURLEncoding.EncodeToString([]byte(runs[len(runs)-1].DueAt.UTC().Format(time.RFC3339Nano)))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getComplianceReportRun(w http.ResponseWriter, r *http.Request) {
	run, err := a.reportRunFromRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	responses, err := a.complianceReportRunResponses(r.Context(), run.TenantID, run)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, responses[0])
}

func (a *API) downloadComplianceReportArtifact(w http.ResponseWriter, r *http.Request) {
	run, err := a.reportRunFromRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if run.Status != "completed" {
		a.writeError(w, errStatus(http.StatusConflict, "report run has no completed signed artifact"))
		return
	}
	if run.Retention.ArtifactExpiredAt != nil {
		a.writeError(w, errStatus(http.StatusGone, "the report retention removed this report on "+
			run.Retention.ArtifactExpiredAt.UTC().Format(time.RFC3339)))
		return
	}
	artifact, err := a.complianceReportArchive.Read(r.Context(), run.ArtifactRef, run.TenantID, run.ID, run.ArtifactDigest)
	if err != nil || a.VerifyScheduledComplianceArtifact(artifact, run) != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "signed report archive is unavailable or failed verification"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=trstctl-report-"+run.ID+".json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("ETag", `"`+run.ArtifactDigest+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(artifact)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(artifact)
}

//trstctl:mutation
func (a *API) requeueComplianceReportRun(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		id, err := reportPathUUID(r)
		if err != nil {
			return 0, nil, err
		}
		run, err := a.store.GetComplianceReportRun(ctx, tenantID, id)
		if err != nil {
			return 0, nil, complianceReportNotFound(err, "compliance report run not found")
		}
		if run.Status != "failed" {
			return 0, nil, errStatus(http.StatusConflict, "only a failed report run can be requeued")
		}
		schedule, err := a.store.GetComplianceReportSchedule(ctx, tenantID, run.ScheduleID)
		if err != nil {
			return 0, nil, complianceReportNotFound(err, "compliance report schedule not found")
		}
		if !schedule.Enabled || !schedule.NextRunAt.Equal(run.DueAt) {
			return 0, nil, errStatus(http.StatusConflict, "report due edge is no longer active; create or resume the intended schedule")
		}
		if blockers := a.complianceReportBlockers(); len(blockers) != 0 {
			return 0, nil, errStatus(http.StatusServiceUnavailable, strings.Join(blockers, " "))
		}
		retry := run
		retry.Status = "retrying"
		retry.RetryGeneration++
		retry.Attempt = 0
		retry.NextAttemptAt = time.Now().UTC()
		retry.ErrorCode = ""
		updated, err := a.orch.RecordComplianceReportRun(ctx, retry)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toComplianceReportRunResponse(updated), nil
	})
}

func (a *API) reportRunFromRequest(r *http.Request) (store.ComplianceReportRun, error) {
	tenantID, ok := a.tenant(r)
	if !ok {
		return store.ComplianceReportRun{}, errStatus(http.StatusUnauthorized, "unauthorized")
	}
	id, err := reportPathUUID(r)
	if err != nil {
		return store.ComplianceReportRun{}, err
	}
	run, err := a.store.GetComplianceReportRun(r.Context(), tenantID, id)
	if err != nil {
		return store.ComplianceReportRun{}, complianceReportNotFound(err, "compliance report run not found")
	}
	return run, nil
}

func complianceReportNotFound(err error, message string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errStatus(http.StatusNotFound, message)
	}
	return err
}
