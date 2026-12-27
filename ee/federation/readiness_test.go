// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/observ"
)

type stallReporterStub struct{ stalled, breached, held int }

func (s stallReporterStub) StallCounts() (int, int) { return s.stalled, s.breached }
func (s stallReporterStub) HeldTenantCount() int    { return s.held }

var _ interface{ ImportReadiness(context.Context) error } = (*Worker)(nil)

// A federation import that is behind shows in /readyz as degraded, never as a
// failure: the importing cluster is the one traffic fails over to (C0428).
func TestFederationImportReadinessIsDegradedNotFailedC0428(t *testing.T) {
	var worker any
	check := observ.Check{Name: "federation_import", Probe: func(context.Context) error { return importReadiness(worker) }}
	if err := check.Probe(t.Context()); err != nil {
		t.Fatalf("no worker yet: %v", err)
	}
	worker = stallReporterStub{}
	if err := check.Probe(t.Context()); err != nil {
		t.Fatalf("a current import reported: %v", err)
	}
	worker = stallReporterStub{stalled: 2, breached: 1, held: 3}
	err := check.Probe(t.Context())
	var degraded observ.DegradedError
	if !errors.As(err, &degraded) {
		t.Fatalf("a behind import = %v, want degraded", err)
	}
	for _, want := range []string{"2 peer(s) stalled", "1 past the recovery point objective", "3 source tenant(s) held"} {
		if !strings.Contains(degraded.Reason, want) {
			t.Fatalf("reason %q does not say %q", degraded.Reason, want)
		}
	}
	ready, results := observ.NewReadiness(nil, check).Evaluate(t.Context())
	if !ready || !strings.HasPrefix(results["federation_import"], "degraded: ") {
		t.Fatalf("readiness = %t %v, want ready and degraded", ready, results)
	}
}
