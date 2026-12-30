// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"testing"
	"time"
)

func TestStaleProbeCleanupCannotReleaseNewerAuthorityProbe(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	m := Message{TenantID: "tenant-a", Destination: "external-ca.issue", EffectLane: "external-ca.issue:authority:a"}
	o := NewOutbox(nil, WithCircuitBreaker(1, time.Minute))
	o.recordCircuitFailure(m, errors.New("first failure"), now)
	now = now.Add(2 * time.Minute)
	scope := DestinationScope{IncludePrefixes: []string{"external-ca.issue"}}
	_, old := o.reserveHalfOpenProbes(now, scope)
	if len(old) != 1 {
		t.Fatal("first probe was not reserved")
	}
	o.recordCircuitSuccess(m, now)
	o.recordCircuitFailure(m, errors.New("later failure"), now)
	now = now.Add(2 * time.Minute)
	_, current := o.reserveHalfOpenProbes(now, scope)
	if len(current) != 1 {
		t.Fatal("later probe was not reserved")
	}
	o.releaseUnclaimedHalfOpenProbes(old, circuitKey{}, now, 0)
	blocked, reserved := o.reserveHalfOpenProbes(now, scope)
	if len(blocked) != 1 || len(reserved) != 0 {
		t.Fatal("stale cleanup allowed a competing probe against the same authority")
	}
	o.releaseUnclaimedHalfOpenProbes(current, circuitKey{}, now, 0)
	blocked, reserved = o.reserveHalfOpenProbes(now, scope)
	if len(blocked) != 0 || len(reserved) != 1 {
		t.Fatal("current owner could not release its probe")
	}
}

func TestCircuitRetryDelayIsBoundToTenantAndLane(t *testing.T) {
	now := time.Unix(1_900_000_000, 0).UTC()
	o := NewOutbox(nil, WithCircuitBreaker(2, time.Minute), WithNow(func() time.Time { return now }))
	m := Message{TenantID: "tenant-a", Destination: "acme.dns01.present", EffectLane: "acme.dns01:zone:example.test"}
	fail := func() { o.recordCircuitFailure(m, errors.New("refused"), now) }
	check := func(tenant, lane string, want time.Duration) {
		t.Helper()
		if got := o.CircuitRetryDelay(tenant, lane); got != want {
			t.Fatalf("retry delay for %s %s: got %v, want %v", tenant, lane, got, want)
		}
	}
	fail()
	check(m.TenantID, m.EffectLane, 0)
	fail()
	now = now.Add(5 * time.Second)
	check(m.TenantID, m.EffectLane, 55*time.Second)
	check("tenant-b", m.EffectLane, 0)
	check(m.TenantID, "acme.dns01:zone:other.test", 0)
	now = now.Add(time.Minute)
	check(m.TenantID, m.EffectLane, 0)
	_, probes := o.reserveHalfOpenProbes(now, DestinationScope{})
	if len(probes) != 1 {
		t.Fatalf("expected one available probe, got %d", len(probes))
	}
	check(m.TenantID, m.EffectLane, 0)
	fail()
	check(m.TenantID, m.EffectLane, time.Minute)
	o.recordCircuitSuccess(m, now)
	check(m.TenantID, m.EffectLane, 0)
}
