// SPDX-License-Identifier: BUSL-1.1

package migration_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/migration"
)

// compromiseRun is three cohorts on hosts that trust the common root already: one site
// first, then two sites, then one that waits for a confirmation.
func compromiseRun(t *testing.T) (migration.Run, []migration.Action) {
	t.Helper()
	member := func(id string) migration.RunMember {
		return migration.RunMember{IdentityID: id, Binding: migration.MemberBinding{Target: id,
			TargetID: "target-" + id, TrustAlreadyHeld: "same root"}}
	}
	run, actions, err := migration.StartRun(migration.Run{
		ID: "11111111-1111-1111-1111-111111111141",
		Incident: &migration.IncidentPlan{Mode: migration.IncidentModeLive, CompromisedIssuerID: "old",
			ReplacementAuthorityID: "new", ExactTrustStoreIDs: []string{"h"}, ExactTrustHosts: []string{"h"},
			AffectedIdentityIDs: []string{"a", "b", "c", "d"}, RevocationOnCommand: true},
		Waves: []migration.RunWave{
			{ID: "first", Ordinal: 1, Members: []migration.RunMember{member("a")}},
			{ID: "web", Ordinal: 2, Members: []migration.RunMember{member("b"), member("c")}},
			{ID: "pay", Ordinal: 3, Confirm: true, Members: []migration.RunMember{member("d")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return run, actions
}

// serve reports every issue or restore action as verified, and returns what follows.
func serve(t *testing.T, run migration.Run, actions []migration.Action) (migration.Run, []migration.Action) {
	t.Helper()
	var next []migration.Action
	for _, action := range actions {
		stage := migration.StageSuccessor
		switch action.Kind {
		case migration.ActionRollbackSuccessor:
			stage = migration.StageRollbackSuccessor
		case migration.ActionRevokePredecessor:
			stage = migration.StageRevocation
		}
		var got []migration.Action
		var err error
		run, got, err = migration.Observe(run, migration.Observation{WaveID: action.WaveID,
			IdentityID: action.IdentityID, Stage: stage, Verdict: migration.VerdictVerified})
		if err != nil {
			t.Fatalf("%s %s: %v", action.Kind, action.IdentityID, err)
		}
		next = append(next, got...)
	}
	return run, next
}

func names(actions []migration.Action) string {
	out := make([]string, 0, len(actions))
	for _, a := range actions {
		out = append(out, string(a.Kind)+":"+a.IdentityID)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func second(_ migration.Run, _ []migration.Action, err error) error { return err }

func TestCompromiseRunHoldsTakesBackMovesAgainAndRevokesOnCommand(t *testing.T) {
	run, actions := compromiseRun(t)
	if got := names(actions); got != "issue_successor:a" {
		t.Fatalf("first cohort: %s", got)
	}
	run, actions = serve(t, run, actions)
	if got := names(actions); got != "issue_successor:b issue_successor:c" {
		t.Fatalf("second cohort goes on by itself and revokes nothing: %s", got)
	}
	run, actions = serve(t, run, actions)
	if run.Status != migration.RunPaused || run.AwaitingConfirmation != "pay" || len(actions) != 0 {
		t.Fatalf("the third cohort must wait for a person: %s %q %v", run.Status, run.AwaitingConfirmation, actions)
	}

	// One site of the second group goes back; the others stay.
	run, actions, err := migration.StartTakeBack(run, []string{"c"})
	if err != nil || names(actions) != "rollback_successor:c" {
		t.Fatalf("take back one site: %s %v", names(actions), err)
	}
	run, actions = serve(t, run, actions)
	if run.Status != migration.RunPaused || !run.Waves[1].Members[1].TakenBack || run.Waves[1].Members[0].TakenBack || len(actions) != 0 {
		t.Fatalf("after the take-back: %s %+v %v", run.Status, run.Waves[1].Members, actions)
	}

	// Going on moves the waiting group first; the taken-back site waits for another word.
	run, actions, err = migration.ResumeRun(run)
	if err != nil || names(actions) != "issue_successor:d" {
		t.Fatalf("go on: %s %v", names(actions), err)
	}
	run, actions = serve(t, run, actions)
	if run.Status != migration.RunPaused || run.AwaitingConfirmation != "web" || len(actions) != 0 {
		t.Fatalf("the taken-back site must wait: %s %q %v", run.Status, run.AwaitingConfirmation, actions)
	}
	if _, _, err := migration.StartRevocation(run); err == nil {
		t.Fatal("revocation must wait until every service has moved")
	}
	run, actions, err = migration.ResumeRun(run)
	if err != nil || names(actions) != "issue_successor:c" || run.Waves[1].Members[1].Generation != 1 {
		t.Fatalf("move it again: %s %v", names(actions), err)
	}
	run, actions = serve(t, run, actions)
	if run.Status != migration.RunComplete || len(actions) != 0 {
		t.Fatalf("complete: %s %v", run.Status, actions)
	}

	// A complete run can still take a whole group back.
	back, actions, err := migration.StartTakeBack(run, []string{"b", "c"})
	if err != nil || names(actions) != "rollback_successor:b rollback_successor:c" {
		t.Fatalf("take back a group: %s %v", names(actions), err)
	}
	if back.Status != migration.RunRollingBack {
		t.Fatalf("status %s", back.Status)
	}

	run, actions, err = migration.StartRevocation(run)
	if err != nil || names(actions) != "revoke_predecessor:a" {
		t.Fatalf("revoke: %s %v", names(actions), err)
	}
	for len(actions) > 0 {
		run, actions = serve(t, run, actions)
	}
	if run.Status != migration.RunComplete {
		t.Fatalf("after revocation: %s", run.Status)
	}
	for _, err := range []error{
		second(migration.StartTakeBack(run, []string{"a"})),
		second(migration.StartRollback(run, time.Now())),
	} {
		if err == nil || !strings.Contains(err.Error(), "irreversible") {
			t.Fatalf("going back after revocation: %v", err)
		}
	}
}

func TestCompromiseRunPausesOnAFailedSiteAndRollsBackWholeWhenAsked(t *testing.T) {
	run, actions := compromiseRun(t)
	run, actions = serve(t, run, actions)
	run, got, err := migration.Observe(run, migration.Observation{WaveID: "web", IdentityID: "b",
		Stage: migration.StageSuccessor, Verdict: migration.VerdictFailed})
	if err != nil || run.Status != migration.RunPaused || len(got) != 0 {
		t.Fatalf("a failed site pauses, it does not undo the estate: %s %v %v", run.Status, got, err)
	}
	run = migration.KeepSuccessors(run, map[string]string{"a": "its host keeps the previous certificate no longer"})
	run, actions, err = migration.StartRollback(run, time.Now())
	if err != nil || names(actions) != "rollback_successor:b rollback_successor:c" {
		t.Fatalf("rollback: %s %v", names(actions), err)
	}
	run, actions = serve(t, run, actions)
	if run.Status != migration.RunRolledBack || len(actions) != 0 {
		t.Fatalf("a kept site is left alone: %s %v", run.Status, actions)
	}
}
