// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/observ"
)

type fakeAnchorWorker struct {
	interval time.Duration
	err      error
	runs     int
}

func (w *fakeAnchorWorker) RunOnce(context.Context) (editionseam.AuditAnchorSummary, error) {
	w.runs++
	return editionseam.AuditAnchorSummary{TenantsAnchored: 3, TenantsUnchanged: 1}, w.err
}

func (w *fakeAnchorWorker) Interval() time.Duration { return w.interval }

// A147: the continuous anchoring status says whether the deployment anchors,
// is off or fails, the leader's pass is counted, and a failed pass is reported
// to every tenant without the cause, which names another tenant.
func TestAuditAnchoringStatusAndMetrics(t *testing.T) {
	worker := &fakeAnchorWorker{interval: 30 * time.Minute}
	registry := observ.NewRegistry()
	a := newAnchorSupervisor(registry, nil, worker, "")
	if got := a.Status(); got.State != "anchoring" || got.Cadence != 30*time.Minute || !got.LastRunAt.IsZero() {
		t.Fatalf("before a pass = %+v", got)
	}
	if sum, err := a.RunOnce(t.Context()); err != nil || sum.TenantsAnchored != 3 || worker.runs != 1 {
		t.Fatalf("pass = %+v, %v (runs %d)", sum, err, worker.runs)
	}
	if got := a.Status(); got.State != "anchoring" || got.LastRunAt.IsZero() {
		t.Fatalf("after a pass = %+v", got)
	}
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	worker.err = errors.New("audit anchoring: tenant " + otherTenant + ": the timestamp authority did not answer")
	if _, err := a.RunOnce(t.Context()); err == nil {
		t.Fatal("a failed pass was hidden")
	}
	failing := a.Status()
	if failing.State != "failing" || strings.Contains(failing.Detail, otherTenant) || failing.Detail == "" {
		t.Fatalf("failing status = %+v", failing)
	}
	recorder := httptest.NewRecorder()
	registry.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		"trstctl_audit_anchor_runs_total 2",
		"trstctl_audit_anchors_total 6",
		"trstctl_audit_anchor_failures_total 1",
	} {
		if !strings.Contains(recorder.Body.String(), want) {
			t.Errorf("metrics omit %q", want)
		}
	}
	if got := newAnchorSupervisor(nil, nil, nil, "Continuous anchoring is off: audit.anchor_interval is 0s.").Status(); got.State != "off" || !strings.Contains(got.Detail, "0s") {
		t.Fatalf("anchoring that is off = %+v", got)
	}
}
