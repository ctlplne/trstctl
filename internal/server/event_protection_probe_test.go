// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/observ"
)

// Real source/runtime, no new goroutine or test key material. This exercises the
// no-queue readiness bulkhead and release after canceled verification; the
// separate served cases exercise actual active file-key loss and recovery.
func TestEventProtectionProbeRejectsBusyAndCanceledChecksWithoutLeakingCustody(t *testing.T) {
	st := newServerTestStore(t)
	cfg := eventProtectionRuntimeConfigFixture(t)
	key := testAuditSigningKey(t)
	log, protection, err := openConfiguredEventSource(t.Context(), cfg, st, key, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = protection.Close() })
	t.Cleanup(func() { _ = log.Close() })
	if err := protection.probeCurrentCustody(t.Context()); err != nil {
		t.Fatal(err)
	}
	protection.probeSlots <- struct{}{}
	started := time.Now()
	busy := protection.probeCurrentCustody(t.Context())
	if busy == nil || time.Since(started) >= loadSensitiveProbeBudget {
		t.Fatal("busy custody probe queued or reported healthy")
	}
	<-protection.probeSlots
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	canceled := protection.probeCurrentCustody(ctx)
	if canceled == nil {
		t.Fatal("canceled custody verification reported ready")
	}
	// A busy probe is shed as a degraded verdict (it never queues and never
	// fails readiness); a canceled verification is the closed unavailable text.
	var shed observ.DegradedError
	if !errors.As(busy, &shed) || busy.Error() != "degraded: event-key custody check is already running" {
		t.Fatalf("busy custody probe was not shed as the closed degraded verdict: %v", busy)
	}
	if canceled.Error() != "event-key custody cannot be verified yet" {
		t.Fatal("canceled custody probe leaked private cause")
	}
	for _, failure := range []error{busy, canceled} {
		if strings.Contains(failure.Error(), cfg.Privacy.EventProtection.KeyDirectory) {
			t.Fatal("public probe result leaked private location")
		}
	}
	if err := protection.probeCurrentCustody(t.Context()); err != nil {
		t.Fatalf("failed probe retained its only slot: %v", err)
	}
}
