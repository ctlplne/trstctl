// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/observ"
)

type stallReporterStub struct{ stalled, breached, held int }

func (s stallReporterStub) StallCounts() (int, int) { return s.stalled, s.breached }
func (s stallReporterStub) HeldTenantCount() int    { return s.held }
func (stallReporterStub) Run(context.Context) error { return nil }
func (stallReporterStub) Close() error              { return nil }

// A federation import that is behind shows in /readyz as degraded, never as a
// failure: the importing cluster is the one traffic fails over to (C0428).
func TestFederationImportReadinessIsDegradedNotFailedC0428(t *testing.T) {
	var worker FederationWorker
	check := federationImportCheck(func() FederationWorker { return worker })
	if check.Name != "federation_import" {
		t.Fatalf("check name = %q", check.Name)
	}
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

// A stalled federation peer is a metric an alert can fire on, not only a log
// line (C0428).
func TestFederationStallCountsArePublishedC0428(t *testing.T) {
	s := &Server{registry: observ.NewRegistry()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.sampleFederationStalls(ctx, stallReporterStub{stalled: 2, breached: 1, held: 3}, time.Hour)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var out bytes.Buffer
		_ = s.registry.WriteProm(&out)
		if bytes.Contains(out.Bytes(), []byte("trstctl_federation_peers_stalled 2")) &&
			bytes.Contains(out.Bytes(), []byte("trstctl_federation_peers_rpo_breached 1")) &&
			bytes.Contains(out.Bytes(), []byte("trstctl_federation_tenants_held 3")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stall gauges not published:\n%s", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}
