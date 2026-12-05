// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/observ"
)

type stallReporterStub struct{ stalled, breached int }

func (s stallReporterStub) StallCounts() (int, int) { return s.stalled, s.breached }

// A stalled federation peer is a metric an alert can fire on, not only a log
// line (C0428).
func TestFederationStallCountsArePublishedC0428(t *testing.T) {
	s := &Server{registry: observ.NewRegistry()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.sampleFederationStalls(ctx, stallReporterStub{stalled: 2, breached: 1}, time.Hour)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var out bytes.Buffer
		_ = s.registry.WriteProm(&out)
		if bytes.Contains(out.Bytes(), []byte("trstctl_federation_peers_stalled 2")) &&
			bytes.Contains(out.Bytes(), []byte("trstctl_federation_peers_rpo_breached 1")) {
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
