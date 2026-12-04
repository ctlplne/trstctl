// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

// C0276: one agent's workload SVID fetches are rate-limited at the control
// plane; another agent is unaffected and tokens refill over time.
func TestC0276WorkloadSVIDLimiterBoundsOneAgent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := &workloadSVIDLimiter{now: func() time.Time { return now }}
	for i := 0; i < workloadSVIDBurst; i++ {
		if !l.allow("agent-a") {
			t.Fatalf("request %d refused inside the burst", i)
		}
	}
	if l.allow("agent-a") {
		t.Fatal("request past the burst was admitted")
	}
	if !l.allow("agent-b") {
		t.Fatal("another agent was refused")
	}
	now = now.Add(workloadSVIDRefillEvery)
	if !l.allow("agent-a") {
		t.Fatal("no token refilled")
	}
}
