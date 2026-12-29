// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/observ"
)

// anchorPass is one anchoring pass at its cadence; AnchorWorker is it.
type anchorPass interface {
	RunOnce(context.Context) (editionseam.AuditAnchorSummary, error)
	Interval() time.Duration
}

// anchorSupervisor runs continuous anchoring (A147) and reports its state to
// the audit anchoring status surface.
type anchorSupervisor struct {
	worker    anchorPass
	offReason string
	logger    *slog.Logger
	runs      *observ.Counter
	anchored  *observ.Counter
	failures  *observ.Counter
	lastOK    *observ.Gauge

	mu         sync.Mutex
	lastRunAt  time.Time
	lastFailed bool
}

// newAnchorSupervisor supervises worker; a nil worker is anchoring that is off,
// for offReason.
func newAnchorSupervisor(registry *observ.Registry, logger *slog.Logger, worker anchorPass, offReason string) *anchorSupervisor {
	if logger == nil {
		logger = slog.Default()
	}
	a := &anchorSupervisor{worker: worker, offReason: offReason, logger: logger}
	if registry != nil && worker != nil {
		a.runs = registry.CounterVec("trstctl_audit_anchor_runs_total", "Continuous audit anchoring passes.", nil).WithLabelValues()
		a.anchored = registry.CounterVec("trstctl_audit_anchors_total", "Tenant audit chains timestamped by continuous anchoring.", nil).WithLabelValues()
		a.failures = registry.CounterVec("trstctl_audit_anchor_failures_total", "Continuous audit anchoring passes that failed.", nil).WithLabelValues()
		a.lastOK = registry.Gauge("trstctl_audit_anchor_last_success_timestamp_seconds", "Unix timestamp of the last successful continuous audit anchoring pass.")
	}
	return a
}

// Run anchors on the worker's cadence until ctx is canceled. It anchors once on
// start, so a restart does not leave the newest records waiting a full interval.
// Anchoring that is off returns at once.
func (a *anchorSupervisor) Run(ctx context.Context) {
	if a.worker == nil {
		return
	}
	_, _ = a.RunOnce(ctx)
	t := time.NewTicker(a.worker.Interval())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = a.RunOnce(ctx)
		}
	}
}

// RunOnce performs one anchoring pass and records its outcome.
func (a *anchorSupervisor) RunOnce(ctx context.Context) (editionseam.AuditAnchorSummary, error) {
	if a.worker == nil {
		return editionseam.AuditAnchorSummary{}, nil
	}
	sum, err := a.worker.RunOnce(ctx)
	a.mu.Lock()
	a.lastRunAt, a.lastFailed = time.Now().UTC(), err != nil
	a.mu.Unlock()
	if a.runs != nil {
		a.runs.Inc()
		a.anchored.Add(float64(sum.TenantsAnchored))
	}
	if err != nil {
		if a.failures != nil {
			a.failures.Inc()
		}
		a.logger.Error("audit anchoring run failed", slog.String("error", err.Error()))
		return sum, err
	}
	if a.lastOK != nil {
		a.lastOK.Set(float64(time.Now().Unix()))
	}
	if sum.TenantsAnchored > 0 {
		a.logger.Info("audit anchoring timestamped tenant audit chains", slog.Int("tenants", sum.TenantsAnchored))
	}
	return sum, nil
}

// Status is the supervisor's state for the status surface.
func (a *anchorSupervisor) Status() api.AuditAnchoringRuntime {
	if a.worker == nil {
		return api.AuditAnchoringRuntime{State: "off", Detail: a.offReason}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := api.AuditAnchoringRuntime{State: "anchoring", Cadence: a.worker.Interval(), LastRunAt: a.lastRunAt}
	if a.lastFailed {
		// The cause names a tenant and stays in the server log; a tenant's
		// status says only that the pass failed.
		out.State = "failing"
		out.Detail = "The last anchoring pass failed: the timestamp authority or the audit log could not be reached. The server log has the cause; the next pass retries."
	}
	return out
}
