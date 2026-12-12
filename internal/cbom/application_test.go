// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func applicationFixture() (time.Time, ApplicationChange, []store.EndpointVerification) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	c := ApplicationChange{
		TenantID: "shop", Fingerprint: strings.Repeat("a", 64), Previous: strings.Repeat("b", 64),
		StartedAt: now.Add(-10 * time.Minute), Direction: "replace",
	}
	var observations []store.EndpointVerification
	for i, name := range []string{"cart-a", "cart-b", "cart-c"} {
		id := name + "-id"
		address := name + ".example.test:443"
		c.Backends = append(c.Backends, ReviewedBackend{TargetID: id, Name: name, Address: address, Revision: "r1"})
		observations = append(observations, store.EndpointVerification{
			TenantID: c.TenantID, EndpointID: id, Address: address, Vantage: "relay",
			Reached: true, ExpectedFingerprint: c.Fingerprint, ObservedFingerprint: c.Fingerprint,
			LastCheckedAt: now.Add(-time.Minute), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			EvidenceDigest: strings.Repeat(string(rune('c'+i)), 64), AgentCommonName: "observer", EventSequence: uint64(i + 1),
		})
	}
	return now, c, observations
}

func TestApplicationKeepsTheReviewedBackendsUntilEachIsObserved(t *testing.T) {
	now, c, rows := applicationFixture()
	old := rows[2]
	old.ObservedFingerprint = c.Previous
	old.Mismatch = "fingerprint"
	got := c.Evaluate(now, []store.EndpointVerification{rows[0], rows[1], old, rows[0]})
	if got.Verified != 2 || got.Expected != 3 || got.State != "open" || got.Backends[2].Name != "cart-c" ||
		got.Backends[2].State != "previous" || got.Backends[2].ObservedFingerprint != c.Previous {
		t.Fatalf("partial rollout %+v", got)
	}
	// A restart reconstructs the decision from a saved change and the same receipts.
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var restart ApplicationChange
	if err = json.Unmarshal(payload, &restart); err != nil {
		t.Fatal(err)
	}
	if got = restart.Evaluate(now, rows[:2]); got.State != "open" || got.Expected != 3 || got.Backends[2].State != "missing" {
		t.Fatalf("missing member %+v", got)
	}
	rows[2].EventSequence++
	if got = restart.Evaluate(now, append(rows, old)); got.State != "verified" || got.Verified != 3 {
		t.Fatalf("wrong receipt won %+v", got)
	}
	old.EventSequence = 5
	if got = restart.Evaluate(now, append(rows, old)); got.State != "open" || got.Verified != 2 {
		t.Fatalf("drift did not reopen %+v", got)
	}
	// Rollback needs its own observations after the inverse operation began.
	restart.Direction = "rollback"
	restart.StartedAt = now
	if got = restart.Evaluate(now, rows); got.State != "open" || got.Verified != 0 {
		t.Fatalf("reused forward proof %+v", got)
	}
	for i := range rows {
		rows[i].ExpectedFingerprint = c.Previous
		rows[i].ObservedFingerprint = c.Previous
		rows[i].LastCheckedAt = now.Add(time.Second)
	}
	if got = restart.Evaluate(now.Add(time.Minute), rows); got.State != "rolled_back" || got.Verified != 3 || got.Fingerprint != c.Previous {
		t.Fatalf("rollback %+v", got)
	}
}

func TestApplicationDoesNotTreatUnknownOrUnrelatedEvidenceAsProof(t *testing.T) {
	cases := map[string]func(*store.EndpointVerification, time.Time){
		"other tenant":                func(r *store.EndpointVerification, _ time.Time) { r.TenantID = "other" },
		"other endpoint":              func(r *store.EndpointVerification, _ time.Time) { r.EndpointID = "another" },
		"same name different address": func(r *store.EndpointVerification, _ time.Time) { r.Address = "other.test:443" },
		"expired":                     func(r *store.EndpointVerification, n time.Time) { r.NotAfter = n },
		"not valid yet":               func(r *store.EndpointVerification, n time.Time) { r.NotBefore = n.Add(time.Hour) },
		"no signed transcript":        func(r *store.EndpointVerification, _ time.Time) { r.EvidenceDigest = "" },
		"no reporter":                 func(r *store.EndpointVerification, _ time.Time) { r.AgentCommonName = "" },
		"no event":                    func(r *store.EndpointVerification, _ time.Time) { r.EventSequence = 0 },
		"unreachable":                 func(r *store.EndpointVerification, _ time.Time) { r.Reached = false },
		"before change":               func(r *store.EndpointVerification, n time.Time) { r.LastCheckedAt = n.Add(-time.Hour) },
		"future":                      func(r *store.EndpointVerification, n time.Time) { r.LastCheckedAt = n.Add(time.Second) },
		"unexpected fingerprint":      func(r *store.EndpointVerification, _ time.Time) { r.ObservedFingerprint = strings.Repeat("9", 64) },
		"wrong expectation":           func(r *store.EndpointVerification, _ time.Time) { r.ExpectedFingerprint = strings.Repeat("8", 64) },
		"local only":                  func(r *store.EndpointVerification, _ time.Time) { r.Vantage = "local" },
		"chain mismatch":              func(r *store.EndpointVerification, _ time.Time) { r.Mismatch = "chain" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			now, c, rows := applicationFixture()
			mutate(&rows[2], now)
			result := c.Evaluate(now, rows)
			if result.Verified != 2 || result.State != "open" || result.Backends[2].NextAction == "" {
				t.Fatalf("bad closure %+v", result)
			}
		})
	}
}

func TestApplicationRejectsEmptyAndAmbiguousMembership(t *testing.T) {
	now, c, rows := applicationFixture()
	for _, bad := range []ApplicationChange{
		{}, {TenantID: c.TenantID, Direction: "replace", Fingerprint: c.Fingerprint, StartedAt: c.StartedAt},
		func() ApplicationChange {
			d := c
			d.Backends = append([]ReviewedBackend{}, c.Backends...)
			d.Backends[1].Address = d.Backends[0].Address
			return d
		}(),
		func() ApplicationChange { d := c; d.Backends = append(d.Backends, c.Backends[0]); return d }(),
		func() ApplicationChange { d := c; d.Direction = "rollback"; d.Previous = ""; return d }(),
	} {
		if bad.Evaluate(now, rows).State != "unknown" {
			t.Fatal("invalid comparison reached a verdict")
		}
	}
	c.StartedAt = now.Add(-24 * time.Hour)
	if got := c.Evaluate(now.Add(3*time.Hour), rows); got.State != "open" || got.Backends[0].State != "stale" {
		t.Fatalf("stale evidence %+v", got)
	}
}
