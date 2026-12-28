// SPDX-License-Identifier: BUSL-1.1

package agentupgrade_test

import (
	"strings"
	"testing"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
)

// A machine that fetched its build as the window closed installs it in the next
// one. The rollout says so and does not count it against the ring.
func TestRolloutSaysThatAnOrderWaitsForTheWindow(t *testing.T) {
	now := time.Now()
	seen := now
	m := fleet.Machine{ID: "m1", Ring: fleet.RingCanary, Version: "v1.0.0", LastSeen: &seen, Dispatched: true,
		DispatchedAt: now.Add(-48 * time.Hour), Claimed: true, Working: true, WindowClosed: true}
	s := fleet.Classify(m, "v1.1.0", now.Add(-fleet.VerifyGrace))
	if s.State != fleet.MachineUpgrading || !strings.Contains(s.Reason, "next maintenance window") {
		t.Fatalf("standing = %s %q", s.State, s.Reason)
	}
	p := fleet.Decide(fleet.RingCanary, []fleet.Standing{s}, 10, false)
	if p.Wait != "Waiting for the next maintenance window." || p.Blocked != "" {
		t.Fatalf("plan = %+v", p)
	}
	// A restart during the wait lets the claim lapse. Nothing was installed, so
	// the machine neither halts the rollout nor is forgotten.
	m.Working = false
	if s := fleet.Classify(m, "v1.1.0", now.Add(-fleet.VerifyGrace)); s.State != fleet.MachineUpgrading {
		t.Fatalf("after a restart = %s %q", s.State, s.Reason)
	}
	gone := now.Add(-time.Hour)
	m.LastSeen = &gone
	if s := fleet.Classify(m, "v1.1.0", now.Add(-fleet.VerifyGrace)); s.State != fleet.MachineOff {
		t.Fatalf("switched off during the wait = %s %q", s.State, s.Reason)
	}
	m.LastSeen = &seen
	// One whose guard is installing is not waiting.
	m.Working, m.HandedOverAt = false, now
	if s := fleet.Classify(m, "v1.1.0", now.Add(-fleet.VerifyGrace)); strings.Contains(s.Reason, "window") {
		t.Fatalf("standing = %s %q", s.State, s.Reason)
	}
}
