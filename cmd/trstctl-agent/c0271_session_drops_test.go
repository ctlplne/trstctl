// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/sessionobserve"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

type droppingProbes struct{ fakeProbes }

func (*droppingProbes) Fill(s *sessionobserve.Stats) { s.RingDrops, s.RateLimited = 9, 4 }

// C0271: when the probes lose events and no session item completes, the drop
// counters used to go nowhere. The agent now logs the blackout and sends the
// control plane one status finding with the counters.
func TestC0271BlackoutIsLoggedWhenNoItemCarriesTheDropCounters(t *testing.T) {
	var log syncBuffer
	var mu sync.Mutex
	var sent []agent.InventoryFinding
	stop := runSessionObserver(context.Background(), func() []string { return []string{mtls.AgentRoleSessionObserver} },
		func(*sessionobserve.Assembler) (sessionObserver, error) { return &droppingProbes{}, nil },
		func(_ context.Context, f []agent.InventoryFinding) error {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, f...)
			return nil
		},
		5*time.Millisecond, time.Hour, &log)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(log.String(), "ring drops 9") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stop()
	if !strings.Contains(log.String(), "ring drops 9") {
		t.Fatalf("a drop-only blackout was not logged: %q", log.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0].Kind != sessionObserverStatusKind || sent[0].Metadata["ring_drops"] != "9" ||
		sent[0].Metadata["rate_limited"] != "4" || sent[0].Metadata["observer_drops"] != "13" {
		t.Fatalf("a blackout sends one status finding with the counters, once per rise: %+v", sent)
	}
}
