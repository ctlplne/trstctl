// SPDX-License-Identifier: BUSL-1.1

package migration

import (
	"strings"
	"testing"
	"time"
)

func twoHostRun(ended *time.Time) Run {
	member := func(id, target string) RunMember {
		return RunMember{IdentityID: id, Binding: MemberBinding{TargetID: target, RequiredAgentID: "host-a",
			TrustAnchorPath: "/etc/trstctl/next-root.pem"}}
	}
	first, second := member("one", "target-one"), member("two", "target-two")
	first.Binding.PredecessorNotAfter = ended
	return Run{ID: "run", Waves: []RunWave{
		{ID: "canary", Ordinal: 1, Members: []RunMember{first}},
		{ID: "rest", Ordinal: 2, Members: []RunMember{second}},
	}}
}

func TestSharedBindingsNamesTheTrustFileTwoWavesWrite(t *testing.T) {
	got := SharedBindings(twoHostRun(nil))
	if len(got) != 1 || got[0].Member != "two" || !strings.Contains(got[0].Detail, "cannot be shared across waves") ||
		!strings.Contains(got[0].Detail, "canary") {
		t.Fatalf("shared bindings = %+v", got)
	}
}

func TestAssessReportsRefusalsForbiddenJobsAndTheAgentOption(t *testing.T) {
	plan := Plan{ID: "p", Waves: []Wave{{ID: "w", Ordinal: 1, Members: []string{"one"}}}}
	got := Assess(plan, map[string]MemberFacts{"one": {Member: "one", Host: "web-1", HasDeploymentTarget: true, HasVerifyAddress: true,
		Refusals: []string{"agent trust path /x cannot be shared across waves"},
		Needs:    []Need{{Kind: NeedJobKind, Name: "trust.distribute"}, {Kind: NeedAgent, Name: "web-1", Ready: true}}}})
	detail := map[string]string{}
	for _, u := range got.Unknowns {
		detail[u.Kind] = u.Detail
	}
	if got.Migratable != 0 || len(got.Needs) != 2 ||
		!strings.Contains(detail[UnknownStartRefused], "cannot be shared") ||
		!strings.Contains(detail[UnknownJobKindNotAllowed], "trust.distribute") ||
		!strings.Contains(detail[UnknownNoTrustStore], "agent web-1") ||
		!strings.Contains(detail[UnknownNoTrustStore], "--inventory-os-trust-roots /etc/ssl/certs") {
		t.Fatalf("assessment = %+v", got)
	}
}

func TestRollbackKeepsAServiceWhosePreviousCertificateEnded(t *testing.T) {
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	ended := now.Add(-time.Hour)
	run := twoHostRun(&ended)
	run.Status = RunComplete
	for i := range run.Waves {
		run.Waves[i].Started, run.Waves[i].Phase = true, PhaseComplete
		m := &run.Waves[i].Members[0]
		m.TrustVerdict, m.SuccessorVerdict = VerdictVerified, VerdictVerified
	}
	rolling, actions, err := StartRollback(run, now)
	if err != nil || len(actions) != 1 || actions[0].IdentityID != "two" {
		t.Fatalf("rollback = %+v actions=%+v err=%v", rolling, actions, err)
	}
	// The other service goes back, but the trust file stays: the kept one needs it.
	rolled, actions, err := Observe(rolling, Observation{WaveID: "rest", IdentityID: "two", Stage: StageRollbackSuccessor, Verdict: VerdictVerified})
	if err != nil || rolled.Status != RunRolledBack || len(actions) != 0 {
		t.Logf("%+v", rolled)
		t.Fatalf("after the restore: status=%s actions=%+v err=%v", rolled.Status, actions, err)
	}
	if kept := rolled.Waves[0].Members[0]; !strings.Contains(kept.KeptSuccessor, "ended on") || kept.RollbackSuccessorVerdict != VerdictNotApplicable {
		t.Fatalf("kept member = %+v", kept)
	}
	// Nothing to do at all is refused with what to do instead.
	run.Waves[1].Members[0].Binding.PredecessorNotAfter = &ended
	if _, _, err := StartRollback(run, now); err == nil || !strings.Contains(err.Error(), "issue a new certificate from the old CA") {
		t.Fatalf("rollback of ended predecessors err = %v", err)
	}
}
