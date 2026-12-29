// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
)

// SecretRotationSchedulerSubject names the leader's own rotation scheduler in
// the audit log. Each schedule's run still carries the schedule's authority.
const SecretRotationSchedulerSubject = "system:secret-rotation-scheduler"

// SecretRotationSystemRun is what one scheduler tick did for one tenant.
type SecretRotationSystemRun struct {
	Status           int
	Ran              int
	Scanned          int
	Deferred         int
	Complete         bool
	FailedScheduleID string
	// Cause is a closed-set description, never provider or store text.
	Cause string
}

// Did reports whether the tick ran, deferred or failed anything, so the caller
// logs only ticks that matter.
func (r SecretRotationSystemRun) Did() bool {
	return r.Ran > 0 || r.Deferred > 0 || r.Failed()
}

// Failed reports whether the tick stopped before it finished its due schedules.
func (r SecretRotationSystemRun) Failed() bool {
	return r.Status != http.StatusOK || r.FailedScheduleID != "" || r.Cause != ""
}

type systemRunWriter struct {
	header http.Header
	status int
	body   []byte
}

func (w *systemRunWriter) Header() http.Header { return w.header }
func (w *systemRunWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}
func (w *systemRunWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.body = append(w.body, b...)
	return len(b), nil
}

// RunDueSecretRotationSchedulesAsSystem runs one tenant's due rotation
// schedules through the same handler as POST /api/v1/secrets/rotation-schedules/run-due,
// under the scheduler's system identity. idempotencyKey names the tick; a
// repeat with the same key replays the first tick's result.
func (a *API) RunDueSecretRotationSchedulesAsSystem(ctx context.Context, tenantID, idempotencyKey string) (SecretRotationSystemRun, error) {
	if a.secrets == nil {
		return SecretRotationSystemRun{}, nil
	}
	ctx = context.WithValue(ctx, principalCtxKey, authz.Principal{
		TenantID: tenantID, Subject: SecretRotationSchedulerSubject,
	})
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: SecretRotationSchedulerSubject})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/secrets/rotation-schedules/run-due", nil)
	if err != nil {
		return SecretRotationSystemRun{}, err
	}
	req.Header.Set("Idempotency-Key", idempotencyKey)
	w := &systemRunWriter{header: http.Header{}}
	a.runDueSecretRotationSchedules(w, req)
	out := SecretRotationSystemRun{Status: w.status}
	var resp secretRotationDueRunResponse
	if json.Unmarshal(w.body, &resp) == nil && (resp.Runs != nil || resp.Deferred != nil) {
		out.Ran, out.Scanned, out.Deferred = resp.Ran, resp.Scanned, len(resp.Deferred)
		out.Complete = resp.Complete
		out.FailedScheduleID = resp.FailedScheduleID
		out.Cause = resp.SystemError
		return out, nil
	}
	if w.status != http.StatusOK {
		out.Cause = "the scheduler tick was refused or is already running"
	}
	return out, nil
}
