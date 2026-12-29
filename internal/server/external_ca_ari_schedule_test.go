// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestUpstreamARIRenewalOverridesLocalWindowAndRetainsExpirySafety(t *testing.T) {
	issued := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(90 * 24 * time.Hour)
	cert := store.Certificate{
		Fingerprint: strings.Repeat("a", 64), NotBefore: &issued, NotAfter: &expires,
		Source: "issued", IssuingExternalCAID: "pebble", CreatedAt: issued,
		IssuanceIdempotencyKey: "issue:transition:pebble",
	}
	cutoff := func(now time.Time) time.Time { return now.Add(30 * 24 * time.Hour) }
	beforeLocal := issued.Add(45 * 24 * time.Hour)
	earlyStart, earlyEnd := issued.Add(40*24*time.Hour), issued.Add(42*24*time.Hour)
	early := store.ACMEUpstreamARI{
		Status: "ready", AuthorityID: "pebble", WindowStart: &earlyStart, WindowEnd: &earlyEnd,
	}
	if _, due := lifecycleRenewalReason(cert, beforeLocal, cutoff(beforeLocal)); due {
		t.Fatal("local estimate unexpectedly open before authoritative early window")
	}
	if reason, due := upstreamARIRenewalReason(cert, early, beforeLocal, cutoff(beforeLocal), defaultLifecycleSchedulerInterval); !due ||
		!strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix) {
		t.Fatalf("early upstream window was missed: due=%v reason=%q", due, reason)
	}
	lateStart, lateEnd := issued.Add(75*24*time.Hour), issued.Add(77*24*time.Hour)
	late := early
	late.WindowStart, late.WindowEnd = &lateStart, &lateEnd
	localOpen := issued.Add(65 * 24 * time.Hour)
	if _, due := lifecycleRenewalReason(cert, localOpen, cutoff(localOpen)); !due {
		t.Fatal("local estimate should be open in this fixture")
	}
	if reason, due := upstreamARIRenewalReason(cert, late, localOpen, cutoff(localOpen), defaultLifecycleSchedulerInterval); due {
		t.Fatalf("local estimate overrode later CA window: %q", reason)
	}
	queued := late
	queued.Status = "queued"
	queued.UpdatedAt = localOpen.Add(-time.Minute)
	firstPoll := queued
	firstPoll.WindowStart, firstPoll.WindowEnd = nil, nil
	if reason, due := upstreamARIRenewalReason(cert, firstPoll, localOpen, cutoff(localOpen), defaultLifecycleSchedulerInterval); due {
		t.Fatalf("fresh queued first poll renewed before CA answered: %q", reason)
	}
	queued.WindowStart, queued.WindowEnd = &earlyStart, &earlyEnd
	queued.UpdatedAt = beforeLocal.Add(-time.Minute)
	if reason, due := upstreamARIRenewalReason(cert, queued, beforeLocal, cutoff(beforeLocal), defaultLifecycleSchedulerInterval); !due ||
		!strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix) {
		t.Fatalf("queued refresh suppressed retained early CA window: due=%v reason=%q", due, reason)
	}
	late.Status = "error" // retain last authoritative window during outage
	if reason, due := upstreamARIRenewalReason(cert, late, localOpen, cutoff(localOpen), defaultLifecycleSchedulerInterval); due {
		t.Fatalf("outage erased prior CA timing: %q", reason)
	}
	emergency := expires.Add(-12 * time.Hour)
	if reason, due := upstreamARIRenewalReason(cert, late, emergency, cutoff(emergency), defaultLifecycleSchedulerInterval); !due ||
		!strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix) {
		t.Fatalf("CA window already passed at emergency: due=%v reason=%q", due, reason)
	}
	futureStart, futureEnd := expires.Add(time.Hour), expires.Add(2*time.Hour)
	impossible := late
	impossible.WindowStart, impossible.WindowEnd = &futureStart, &futureEnd
	if reason, due := upstreamARIRenewalReason(cert, impossible, emergency, cutoff(emergency), defaultLifecycleSchedulerInterval); !due ||
		!strings.HasPrefix(reason, lifecycleFixedRenewalReasonPrefix) {
		t.Fatalf("impossible CA hint suppressed expiry rescue: due=%v reason=%q", due, reason)
	}
	late.Status = "unavailable"
	if reason, due := upstreamARIRenewalReason(cert, late, localOpen, cutoff(localOpen), defaultLifecycleSchedulerInterval); !due ||
		!strings.HasPrefix(reason, lifecycleARIRenewalReasonPrefix) {
		t.Fatalf("no-advertisement did not restore local schedule: due=%v reason=%q", due, reason)
	}
}

// The CA offered the entire 479-second validity period. The final tenth was
// shorter than a one-minute scheduler tick. This fingerprint placed the chosen
// time late enough that waiting for it missed the delivery deadline.
func TestUpstreamARIShortLeafReservesDeliverySweep(t *testing.T) {
	start := time.Date(2026, 12, 12, 7, 10, 26, 0, time.UTC)
	end := start.Add(479 * time.Second)
	cert := store.Certificate{
		Fingerprint: "211b284fcadec8b1a723c8c335f9c9e7393c9942a97eee88866b66bc71fc9be9",
		NotBefore:   &start, NotAfter: &end, IssuingExternalCAID: "pebble",
	}
	ready := store.ACMEUpstreamARI{Status: "ready", AuthorityID: "pebble", WindowStart: &start, WindowEnd: &end}
	queued := store.ACMEUpstreamARI{Status: "queued", AuthorityID: "pebble", UpdatedAt: start}
	for _, observation := range []store.ACMEUpstreamARI{ready, queued} {
		t.Run(observation.Status, func(t *testing.T) {
			sweep := end.Add(-62 * time.Second)
			reason, due := upstreamARIRenewalReason(cert, observation, sweep, sweep.Add(30*24*time.Hour), defaultLifecycleSchedulerInterval)
			// A ready window is planned before its last sixth, so the delivery reserve no
			// longer depends on the expiry fallback; a queued one still does.
			if !due || observation.Status == "queued" && !strings.HasPrefix(reason, lifecycleFixedRenewalReasonPrefix) {
				t.Fatalf("needed expiry fallback with 62s remaining, next sweep leaves only 2s. due=%v reason=%q", due, reason)
			}
		})
	}
}

func TestUpstreamARIFallbackTracksSweepCadence(t *testing.T) {
	start := time.Date(2026, 12, 12, 7, 10, 26, 0, time.UTC)
	for _, tc := range []struct {
		name                         string
		lifetime, interval, wantLead time.Duration
	}{
		{"default minute tick", 8 * time.Minute, 0, 2 * time.Minute},
		{"custom tick", 8 * time.Minute, 40 * time.Second, 80 * time.Second},
		{"fast checks keep final tenth", 8 * time.Minute, 5 * time.Second, 48 * time.Second},
		{"long tick cannot renew a fresh leaf", 90 * time.Second, time.Minute, 45 * time.Second},
		{"normal lifetime keeps one day", 90 * 24 * time.Hour, time.Minute, 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{lifecycleInterval: tc.interval}
			end := start.Add(tc.lifetime)
			cert := store.Certificate{NotBefore: &start, NotAfter: &end}
			cutoff := end.Add(-tc.wantLead)
			if externalARIEmergencyDue(cert, cutoff.Add(-time.Nanosecond), s.lifecycleSweepInterval()) {
				t.Fatal("renewed before the expiry reserve")
			}
			if !externalARIEmergencyDue(cert, cutoff, s.lifecycleSweepInterval()) {
				t.Fatal("missed the start of the expiry reserve")
			}
		})
	}
}

// A CA window as long as the certificate itself must not renew a fresh certificate again,
// nor leave the renewal to its last seconds. A window with an explanation, or one that has
// ended, is followed at once.
func TestPlannedARIRenewalStaysBetweenHalfLifeAndTheLastSixth(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	for _, lifetime := range []time.Duration{16 * time.Minute, 90 * 24 * time.Hour} {
		end := start.Add(lifetime)
		observation := store.ACMEUpstreamARI{Status: "ready", AuthorityID: "pebble", WindowStart: &start, WindowEnd: &end}
		for _, serial := range "0123456789abcdef" {
			cert := store.Certificate{Fingerprint: strings.Repeat(string(serial), 64), NotBefore: &start, NotAfter: &end}
			at, because := plannedARIRenewal(cert, observation, start)
			if at.Before(start.Add(lifetime/2)) || at.After(end.Add(-lifetime/6)) || !strings.Contains(because, "the CA suggests") {
				t.Fatalf("%s %c: planned %s (%s)", lifetime, serial, at.Sub(start), because)
			}
			if again, _ := plannedARIRenewal(cert, observation, start.Add(time.Second)); !again.Equal(at) {
				t.Fatalf("the choice moved from %s to %s", at, again)
			}
		}
		firstTenth := start.Add(lifetime / 10)
		must := observation
		must.WindowEnd, must.ExplanationURL = &firstTenth, "https://ca.example.test/why"
		cert := store.Certificate{Fingerprint: strings.Repeat("a", 64), NotBefore: &start, NotAfter: &end}
		if at, _ := plannedARIRenewal(cert, must, start); at.After(firstTenth) {
			t.Fatalf("a window that the CA explains was delayed to %s", at.Sub(start))
		}
		must.ExplanationURL = ""
		if at, _ := plannedARIRenewal(cert, must, firstTenth); !at.Equal(start) {
			t.Fatalf("an ended window was delayed to %s", at.Sub(start))
		}
	}
}
