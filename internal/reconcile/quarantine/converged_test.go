// SPDX-License-Identifier: BUSL-1.1

package quarantine_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/idem"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
)

// A quarantine is released when a later round finds every authority its cause
// witness compared in agreement (N0054). Before this nothing produced a
// release, and the tenant's orchestrated issuance stayed refused forever.
func TestQuarantine_ReleasedWhenALaterRoundAgrees(t *testing.T) {
	ctx := context.Background()
	log := &memoryLog{}
	mgr := quarantine.NewManager(quarantine.Options{
		Log: log, Idempotency: idem.NewMemory(), Policy: quarantine.ReferencePolicy("vault"), Now: fixedNow,
	})
	evidence := policyViolationEvidence("tenant-a", "vault")
	if _, err := mgr.ObserveWitness(ctx, "idem-enter", evidence); err != nil {
		t.Fatalf("ObserveWitness: %v", err)
	}
	rec, ok := mgr.State().Lookup("tenant-a", "vault")
	if !ok || len(rec.WitnessAuthorities) != 2 {
		t.Fatalf("entered record = %+v, want the witness's two authorities", rec)
	}
	enteredAt := fixedNow().Unix()

	// Rounds that do not resolve the cause release nothing: one that predates
	// the quarantine, one without the witness's other authority, one in another
	// tenant, and a single-authority round.
	for name, c := range map[string]quarantine.Convergence{
		"earlier round":        {TenantID: "tenant-a", RoundID: "r0", Authorities: []string{"vault", "kms"}, AgreedAt: enteredAt - 1},
		"partner not compared": {TenantID: "tenant-a", RoundID: "r1", Authorities: []string{"vault", "aws"}, AgreedAt: enteredAt + 60},
		"another tenant":       {TenantID: "tenant-b", RoundID: "r2", Authorities: []string{"vault", "kms"}, AgreedAt: enteredAt + 60},
		"one authority":        {TenantID: "tenant-a", RoundID: "r3", Authorities: []string{"vault"}, AgreedAt: enteredAt + 60},
	} {
		released, err := mgr.ReleaseConverged(ctx, c)
		if err != nil || len(released) != 0 {
			t.Fatalf("%s: released %+v err=%v, want nothing", name, released, err)
		}
	}
	if open, _ := mgr.State().HasOpenTenantQuarantine(ctx, "tenant-a"); !open {
		t.Fatal("quarantine closed by a round that did not resolve it")
	}

	agreement := quarantine.Convergence{TenantID: "tenant-a", RoundID: "r4", Authorities: []string{"kms", "vault", "aws"}, AgreedAt: enteredAt + 60}
	released, err := mgr.ReleaseConverged(ctx, agreement)
	if err != nil || len(released) != 1 || released[0].AuthorityID != "vault" {
		t.Fatalf("converged release = %+v err=%v, want the vault quarantine", released, err)
	}
	var payload quarantine.Released
	decodeEvent(t, log.events[len(log.events)-1], &payload)
	if payload.Reason != quarantine.ReleaseReasonConverged || payload.AgreementRoundID != "r4" || payload.WitnessID != evidence.Body.WitnessID {
		t.Fatalf("release payload = %+v", payload)
	}
	// A replayed round releases nothing more.
	if again, err := mgr.ReleaseConverged(ctx, agreement); err != nil || len(again) != 0 {
		t.Fatalf("replayed round released %+v err=%v", again, err)
	}
	if n := countEvents(log.events, quarantine.EventTypeReleased); n != 1 {
		t.Fatalf("release events = %d, want 1", n)
	}

	// The release holds across a restart, and issuance is admitted again.
	after := replayIntoFreshManager(t, log)
	decision, err := after.Admit(ctx, editionseam.AdmissionRequest{
		TenantID: "tenant-a", Operation: "renew", IdentityID: "identity-1", IdempotencyKey: "idem-after-converged",
	})
	if err != nil || !decision.Allowed {
		t.Fatalf("admission after the converged release = %+v err=%v", decision, err)
	}
}

// A record entered by an earlier release names no witness authorities; a later
// round of two or more agreeing authorities that includes the quarantined one
// releases it.
func TestQuarantine_LegacyRecordReleasedByAgreementIncludingItsAuthority(t *testing.T) {
	ctx := context.Background()
	log := &memoryLog{}
	legacy := quarantine.Entered{
		TenantID: "tenant-a", AuthorityID: "vault", WitnessID: "w-legacy", Reason: "revocation_state_conflict",
		FromState: quarantine.StateConsistent, ThroughState: quarantine.StateDiverged, ToState: quarantine.StateQuarantined,
		EnteredAt: 1800000000,
	}
	if _, err := log.Append(ctx, enteredEvent(t, "tenant-a", legacy)); err != nil {
		t.Fatal(err)
	}
	mgr := replayIntoFreshManager(t, log)
	if released, err := mgr.ReleaseConverged(ctx, quarantine.Convergence{
		TenantID: "tenant-a", RoundID: "r1", Authorities: []string{"kms", "aws"}, AgreedAt: 1800000100,
	}); err != nil || len(released) != 0 {
		t.Fatalf("a round without the quarantined authority released %+v err=%v", released, err)
	}
	released, err := mgr.ReleaseConverged(ctx, quarantine.Convergence{
		TenantID: "tenant-a", RoundID: "r2", Authorities: []string{"vault", "kms"}, AgreedAt: 1800000100,
	})
	if err != nil || len(released) != 1 {
		t.Fatalf("legacy record release = %+v err=%v", released, err)
	}
}
