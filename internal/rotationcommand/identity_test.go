// SPDX-License-Identifier: BUSL-1.1

package rotationcommand

import (
	"testing"
	"time"
)

func TestRunIDSeparatesTenantRegistrationLifecycles(t *testing.T) {
	const (
		tenantID   = "11111111-1111-1111-1111-111111111111"
		scheduleID = "10600000-0000-4000-8000-000000000001"
	)
	dueAt := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	first := RunID(tenantID, 41, scheduleID, dueAt)
	retry := RunID(tenantID, 41, scheduleID, dueAt)
	next := RunID(tenantID, 42, scheduleID, dueAt)
	legacy := LegacyRunID(tenantID, scheduleID, dueAt)
	if first != retry {
		t.Fatalf("same lifecycle due edge is not deterministic: %q != %q", first, retry)
	}
	if first == next || first == legacy || next == legacy {
		t.Fatalf("lifecycle namespaces overlap: v3/41=%q v3/42=%q v2=%q", first, next, legacy)
	}
	if !Matches(tenantID, 41, scheduleID, first, dueAt, CommandKey(first), TerminalEventID(first)) {
		t.Fatal("v3 identity tuple did not self-validate")
	}
	if Matches(tenantID, 42, scheduleID, first, dueAt, CommandKey(first), TerminalEventID(first)) {
		t.Fatal("run from prior registration validated in current lifecycle")
	}
	if !LegacyMatches(tenantID, scheduleID, legacy, dueAt, CommandKey(legacy), TerminalEventID(legacy)) {
		t.Fatal("N-1 identity is no longer replay-readable")
	}
}

// C0543: the reference identity hashes the tenant's keyed reference of the
// registration sequence, so a tenant that knows every other input and reads the
// run ID cannot solve the hash for the raw stream sequence.
func TestRunIDRefIsNotDerivableFromTheRawRegistrationSequence(t *testing.T) {
	const (
		tenantID   = "11111111-1111-1111-1111-111111111111"
		scheduleID = "10600000-0000-4000-8000-000000000001"
		raw        = uint64(7321)
	)
	dueAt := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	got := RunIDRef(tenantID, raw, scheduleID, dueAt)
	if got == "" || got == RunID(tenantID, raw, scheduleID, dueAt) {
		t.Fatalf("reference run ID = %q, raw run ID = %q", got, RunID(tenantID, raw, scheduleID, dueAt))
	}
	if got != RunIDRef(tenantID, raw, scheduleID, dueAt) {
		t.Fatal("the reference identity is not deterministic")
	}
	// The old derivation, run over every plausible raw sequence (the true one
	// included), never reproduces the new run ID.
	for seq := uint64(1); seq <= 20000; seq++ {
		if RunID(tenantID, seq, scheduleID, dueAt) == got {
			t.Fatalf("the raw derivation reproduces the reference run ID at sequence %d", seq)
		}
	}
	// Nor does the old derivation over the reference itself.
	if ref := RegistrationRef(tenantID, raw); ref == 0 || ref == raw || RunID(tenantID, ref, scheduleID, dueAt) == got {
		t.Fatalf("reference %d is raw or leads back to the run ID", ref)
	}
	if version, ok := VersionOf(tenantID, raw, scheduleID, got, dueAt, CommandKey(got), TerminalEventID(got)); !ok || version != RefEventSchemaVersion {
		t.Fatalf("reference identity classified as (%d, %v)", version, ok)
	}
	legacy := RunID(tenantID, raw, scheduleID, dueAt)
	if version, ok := VersionOf(tenantID, raw, scheduleID, legacy, dueAt, CommandKey(legacy), TerminalEventID(legacy)); !ok || version != EventSchemaVersion {
		t.Fatalf("raw identity classified as (%d, %v)", version, ok)
	}
	// A run from another registration, tenant or due edge fails closed.
	if MatchesVersion(RefEventSchemaVersion, tenantID, raw+1, scheduleID, got, dueAt, CommandKey(got), TerminalEventID(got)) ||
		MatchesVersion(RefEventSchemaVersion, "22222222-2222-2222-2222-222222222222", raw, scheduleID, got, dueAt, CommandKey(got), TerminalEventID(got)) ||
		MatchesVersion(RefEventSchemaVersion, tenantID, raw, scheduleID, got, dueAt.Add(time.Second), CommandKey(got), TerminalEventID(got)) ||
		MatchesVersion(RefEventSchemaVersion, tenantID, raw, scheduleID, legacy, dueAt, CommandKey(legacy), TerminalEventID(legacy)) {
		t.Fatal("a reference identity validated for another registration, tenant, due edge or the raw run ID")
	}
	if RunIDRef(tenantID, 0, scheduleID, dueAt) != "" || MatchesVersion(RefEventSchemaVersion, tenantID, 0, scheduleID, "", dueAt, CommandKey(""), TerminalEventID("")) {
		t.Fatal("an unreferenceable registration produced an identity")
	}
	if !RunIDMatchesAny(got, tenantID, raw, scheduleID, dueAt) || !RunIDMatchesAny(legacy, tenantID, raw, scheduleID, dueAt) ||
		RunIDMatchesAny("", tenantID, raw, scheduleID, dueAt) {
		t.Fatal("either registration-bound run ID must match its due edge, and an empty one never")
	}
}

// Two tenants' references to the same registration positions show neither the
// positions, their order nor their distance.
func TestRegistrationRefsRevealNeitherOrderNorDistance(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	inversions := 0
	for _, p := range orderProbePairs() {
		lo, hi := p[0], p[1]
		for _, tenant := range []string{a, b} {
			rl, rh := RegistrationRef(tenant, lo), RegistrationRef(tenant, hi)
			if rl == 0 || rh == 0 || rl == lo || rh == hi {
				t.Fatalf("%s: raw or empty references for %d and %d", tenant, lo, hi)
			}
			if d := int64(rh) - int64(rl); d == int64(hi-lo) || d == -int64(hi-lo) { // #nosec G115 -- small positive test values (CWE-190)
				t.Fatalf("%s: the distance between %d and %d shows through", tenant, lo, hi)
			}
			if rh < rl {
				inversions++
			}
		}
		if RegistrationRef(a, lo) == RegistrationRef(b, lo) {
			t.Fatalf("two tenants share a reference for position %d", lo)
		}
	}
	if inversions == 0 {
		t.Fatal("every pair keeps its order: the order shows through")
	}
}

// orderProbePairs returns enough position pairs that an order-preserving
// mapping cannot pass by chance. The mask key is random per test process, so
// each pair keeps its order with probability one half; four pairs let about
// one run in 250 see no inversion at all.
func orderProbePairs() [][2]uint64 {
	pairs := [][2]uint64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	for i := uint64(0); i < 60; i++ {
		pairs = append(pairs, [2]uint64{20 + i, 1_000 + 37*i})
	}
	return pairs
}
