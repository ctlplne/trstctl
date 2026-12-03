// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The served half of scheduled CMDB reconciliation (I2).
//
// The control plane configures and ingests; a network relay performs the read.
// There is no CMDB writer and no control-plane HTTP fallback.

type cmdbScheduleBody struct {
	InstanceURL string `json:"instance_url"`
	TokenRef    string `json:"token_ref"`
	CIQuery     string `json:"ci_query"`
	// Kept in the wire shape for an actionable migration error. Relay execution
	// needs no control-plane private-egress grant and true is refused.
	AllowPrivateEndpoint bool `json:"allow_private_endpoint"`
	// IntervalSeconds is how often to re-read. A CMDB is not a real-time
	// system and a tight poll buys nothing but rate limiting.
	IntervalSeconds int  `json:"interval_seconds"`
	Enabled         bool `json:"enabled"`
	// Execution is relay-only. Empty is accepted as the safe default.
	Execution string `json:"execution,omitempty"`
}

type cmdbScheduleResponse struct {
	// Configured distinguishes "never set up" from "set up and paused". They
	// are different operator states and a bare enabled flag merges them.
	Configured           bool   `json:"configured"`
	InstanceURL          string `json:"instance_url"`
	TokenRef             string `json:"token_ref"`
	CIQuery              string `json:"ci_query"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint"`
	IntervalSeconds      int    `json:"interval_seconds"`
	Enabled              bool   `json:"enabled"`
	Execution            string `json:"execution,omitempty"`
	LastRunAt            string `json:"last_run_at,omitempty"`
	// LastError is served, not just logged. A sync that has been failing for a
	// week otherwise looks identical to one that found nothing to do.
	LastError        string `json:"last_error,omitempty"`
	SweepID          string `json:"sweep_id,omitempty"`
	SweepStartedAt   string `json:"sweep_started_at,omitempty"`
	LastAttemptAt    string `json:"last_attempt_at,omitempty"`
	NextCursor       string `json:"next_cursor,omitempty"`
	ReadCount        int    `json:"read_count"`
	ExpectedCount    *int   `json:"expected_count,omitempty"`
	PagesCompleted   int    `json:"pages_completed"`
	CoverageComplete bool   `json:"coverage_complete"`
	CoverageStatus   string `json:"coverage_status"`
	RemovedCount     int    `json:"removed_count"`
	ChangedCount     int    `json:"changed_count"`
	Guidance         string `json:"guidance"`
}

const cmdbScheduleGuidance = "This reads cmdb_ci and never writes to it. A CMDB may fill in " +
	"ownership nobody recorded and may not overwrite ownership a human attested — that becomes a " +
	"conflict for someone to resolve. A CI naming an owner this estate has never heard of does NOT " +
	"create one: a CMDB's assignment group is not evidence that a trstctl owner should exist, and " +
	"auto-creating would build a parallel estate out of the CMDB's typos. The read always runs as " +
	"a durable network-relay job with a per-attempt secret:// token redemption; the control plane " +
	"does not dial the CMDB." +
	" Each relay job reads at most 500 CIs in stable sys_id order. The served read/expected counts and next cursor remain incomplete until a short terminal page commits; dispatch alone is never reported as a successful run."

// minCMDBInterval floors the poll. Below this an operator is generating rate
// limiting, not freshness — a CMDB's ownership columns change on the order of
// days.
const minCMDBInterval = 300

func (a *API) putCMDBSchedule(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var body cmdbScheduleBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := requireAbsoluteURL(body.InstanceURL, "instance_url"); err != nil {
			return 0, nil, err
		}
		if _, err := credref.Parse(body.TokenRef); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest,
				"token_ref: "+err.Error()+". The network relay redeems it per attempt.")
		}
		if body.IntervalSeconds < minCMDBInterval {
			return 0, nil, errStatus(http.StatusBadRequest,
				"interval_seconds must be at least 300; a CMDB's ownership columns change on the order of days, and a tighter poll buys rate limiting rather than freshness")
		}
		execution := strings.TrimSpace(body.Execution)
		if execution != "" && execution != "relay" {
			return 0, nil, errStatus(http.StatusBadRequest,
				"execution must be relay; control-plane external polling was removed because it bypasses the durable outbox and returns private-estate credentials to the brain")
		}
		execution = "relay"
		if body.AllowPrivateEndpoint {
			return 0, nil, errStatus(http.StatusBadRequest,
				"allow_private_endpoint is a control-plane egress grant and is not valid for relay-only CMDB reads; enroll a network relay in the segment instead")
		}
		// The instance must already be an operator-approved ServiceNow
		// destination. Without this a tenant could aim the control plane's
		// credentials at any host it liked and call it a CMDB.
		if _, err := a.approvedServiceNowBinding(serviceNowTicketRequest{
			InstanceURL:          body.InstanceURL,
			TokenRef:             body.TokenRef,
			AllowPrivateEndpoint: false,
			tenantID:             tenantID,
		}, true); err != nil {
			return 0, nil, err
		}
		saved := store.CMDBReconcileSchedule{
			InstanceURL:          strings.TrimSpace(body.InstanceURL),
			TokenRef:             strings.TrimSpace(body.TokenRef),
			CIQuery:              strings.TrimSpace(body.CIQuery),
			AllowPrivateEndpoint: false,
			IntervalSeconds:      body.IntervalSeconds,
			Enabled:              body.Enabled,
			Execution:            execution,
		}
		if err := a.orch.ConfigureCMDBSchedule(ctx, tenantID, projections.CMDBScheduleConfigured{
			InstanceURL: saved.InstanceURL, TokenRef: saved.TokenRef, CIQuery: saved.CIQuery,
			AllowPrivateEndpoint: saved.AllowPrivateEndpoint,
			IntervalSeconds:      saved.IntervalSeconds, Enabled: saved.Enabled,
			Execution: saved.Execution,
		}); errors.Is(err, orchestrator.ErrCMDBSweepInProgress) {
			return 0, nil, errStatus(http.StatusConflict,
				"the current CMDB sweep is incomplete; wait for its retained cursor to finish before replacing the instance, query, token reference, or schedule")
		} else if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, cmdbScheduleFrom(saved, true), nil
	})
}

func (a *API) getCMDBSchedule(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		// a.tenant does NOT write a response. Returning silently here would send
		// an empty 200 to an unauthenticated caller — a read that looks like it
		// succeeded and found no schedule.
		a.writeProblem(w, problemUnauthorized())
		return
	}
	sched, found, err := a.store.GetCMDBReconcileSchedule(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, cmdbScheduleFrom(sched, found))
}

func cmdbScheduleFrom(s store.CMDBReconcileSchedule, found bool) cmdbScheduleResponse {
	out := cmdbScheduleResponse{
		Configured:           found,
		InstanceURL:          s.InstanceURL,
		TokenRef:             s.TokenRef,
		CIQuery:              s.CIQuery,
		AllowPrivateEndpoint: s.AllowPrivateEndpoint,
		IntervalSeconds:      s.IntervalSeconds,
		Enabled:              s.Enabled,
		Execution:            s.Execution,
		LastError:            s.LastError,
		SweepID:              s.CurrentSweepID,
		NextCursor:           s.AfterSysID,
		ReadCount:            s.ReadCount,
		ExpectedCount:        s.ExpectedCount,
		PagesCompleted:       s.PagesCompleted,
		CoverageComplete:     s.CoverageComplete,
		CoverageStatus:       cmdbCoverageStatus(s, found),
		RemovedCount:         s.RemovedCount,
		ChangedCount:         s.ChangedCount,
		Guidance:             cmdbScheduleGuidance,
	}
	if s.LastRunAt != nil {
		out.LastRunAt = s.LastRunAt.UTC().Format(time.RFC3339)
	}
	if s.SweepStartedAt != nil {
		out.SweepStartedAt = s.SweepStartedAt.UTC().Format(time.RFC3339)
	}
	if s.LastAttemptAt != nil {
		out.LastAttemptAt = s.LastAttemptAt.UTC().Format(time.RFC3339)
	}
	return out
}

func cmdbCoverageStatus(s store.CMDBReconcileSchedule, found bool) string {
	switch {
	case !found:
		return "not_configured"
	case !s.Enabled:
		return "paused"
	case s.CurrentSweepID == "":
		return "not_started"
	case s.CoverageComplete:
		return "complete"
	case s.LastError != "":
		return "failed"
	default:
		return "in_progress"
	}
}

// A87: run a CMDB sweep now.
//
// The scheduler dispatches a sweep when the interval elapses; after fixing a
// token reference or a CI query an operator should not have to wait an hour
// to learn whether the read works. Run-now is the scheduler's own dispatch,
// started on request: the same event, the same durable network-relay job, the
// same refusal to stack a read behind an incomplete sweep.

// CMDBRunNow starts a sweep outside the interval. The server owns it because
// dispatch is the scheduler's code path.
type CMDBRunNow interface {
	RunCMDBSweepNow(ctx context.Context, tenantID string) (CMDBRunNowOutcome, error)
}

// CMDBRunNowOutcome is what the server did: Started with a fresh sweep, or
// InFlight naming the sweep (or unclaimed job) already covering the tenant.
type CMDBRunNowOutcome struct {
	Schedule store.CMDBReconcileSchedule
	Started  bool
	InFlight bool
	SweepID  string
}

var (
	ErrCMDBScheduleNotConfigured = errors.New("api: no CMDB schedule is configured")
	ErrCMDBSchedulePaused        = errors.New("api: the CMDB schedule is paused")
)

// WithCMDBRunNow wires the run-now command. Without it the route answers 503.
func WithCMDBRunNow(run CMDBRunNow) Option {
	return func(c *config) { c.cmdbRunNow = run }
}

type cmdbRunNowResponse struct {
	Started  bool                 `json:"started"`
	SweepID  string               `json:"sweep_id,omitempty"`
	Detail   string               `json:"detail"`
	Schedule cmdbScheduleResponse `json:"schedule"`
}

//trstctl:mutation
func (a *API) runCMDBScheduleNow(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.cmdbRunNow == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "CMDB run-now is not configured on this control plane")
		}
		outcome, err := a.cmdbRunNow.RunCMDBSweepNow(ctx, tenantID)
		switch {
		case errors.Is(err, ErrCMDBScheduleNotConfigured):
			return 0, nil, errStatus(http.StatusNotFound, "no CMDB schedule is configured; PUT /api/v1/owners/cmdb-schedule first")
		case errors.Is(err, ErrCMDBSchedulePaused):
			return 0, nil, errStatus(http.StatusConflict, "the CMDB schedule is paused; enable it before running a sweep, so a run-now cannot read behind a deliberate pause")
		case err != nil:
			return 0, nil, err
		}
		if outcome.InFlight {
			return 0, nil, errStatus(http.StatusConflict, "a CMDB sweep is already in flight (sweep "+outcome.SweepID+"); its retained cursor finishes before another read starts, and run-now never stacks a second read behind it")
		}
		return http.StatusAccepted, cmdbRunNowResponse{
			Started: outcome.Started, SweepID: outcome.SweepID,
			Detail:   "a CMDB sweep was dispatched as a durable network-relay job; coverage, cursor and the terminal result are served by GET /api/v1/owners/cmdb-schedule",
			Schedule: cmdbScheduleFrom(outcome.Schedule, true),
		}, nil
	})
}
