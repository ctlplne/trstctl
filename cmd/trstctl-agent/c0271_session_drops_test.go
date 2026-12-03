// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/sessionobserve"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

type droppingProbes struct{ fakeProbes }

func (*droppingProbes) RingDrops() uint64 { return 9 }

// C0271: when the probes lose events and no session item completes, the drop
// counters used to go nowhere. The agent now logs the blackout.
func TestC0271BlackoutIsLoggedWhenNoItemCarriesTheDropCounters(t *testing.T) {
	var log syncBuffer
	reported := false
	stop := runSessionObserver(context.Background(), func() []string { return []string{mtls.AgentRoleSessionObserver} },
		func(*sessionobserve.Assembler) (sessionObserver, error) { return &droppingProbes{}, nil },
		func(context.Context, []agent.InventoryFinding) error { reported = true; return nil },
		5*time.Millisecond, time.Hour, &log)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(log.String(), "ring drops 9") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stop()
	if !strings.Contains(log.String(), "ring drops 9") {
		t.Fatalf("a drop-only blackout was not logged: %q", log.String())
	}
	if reported {
		t.Fatal("nothing should be reported without an item")
	}
}
