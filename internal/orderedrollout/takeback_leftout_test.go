// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"strings"
	"testing"
	"time"
)

// finishTakeBack drives a run that was taken back to its end.
func (l *lab) finishTakeBack(r Run) Run {
	l.t.Helper()
	for range 50 {
		if r.Step.Over() {
			break
		}
		work := Wanted(l.p, r, l.now)
		if len(work) == 0 {
			l.now = l.now.Add(time.Hour)
			r = l.apply(r, Input{Kind: InputTick})
			continue
		}
		r = l.do(r, work[0])
	}
	return r
}

// stoppedAtWeb2 is a run whose second server installed the new certificate and
// could not confirm it, and was then left out.
func stoppedAtWeb2(t *testing.T) (*lab, Run) {
	t.Helper()
	p := testPlan()
	l := newLab(t, p)
	r := l.drive(l.start(), func(r Run) bool { return r.Step == StepSwitch && r.done("web1", PhaseSwitch) })
	for r.Status == StatusRunning {
		l.now = l.now.Add(time.Hour)
		work := Wanted(p, r, l.now)
		if len(work) == 0 {
			t.Fatalf("nothing wanted at %s %s", r.Step, r.Status)
		}
		w := work[0]
		r = l.apply(r, Input{Kind: InputSent, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation})
		l.serve["web2"] = "new"
		r = l.apply(r, Input{Kind: InputAnswer, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation,
			Report: &Report{Answer: &Answer{Units: []Unit{{ID: "web2", State: UnitFailed, Why: "installed, but not confirmed"}}}}})
	}
	return l, l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "web2", UnitID: "web2", Reason: "look at it later"})
}

// Take back brings every unit back that was changed, also one that was left out
// afterwards.
func TestTakingBackUndoesAChangedUnitThatWasLeftOut(t *testing.T) {
	l, r := stoppedAtWeb2(t)
	r = l.finishTakeBack(l.apply(r, Input{Kind: InputTakeBack}))
	if r.Step != StepUndone || l.calls["web2 undo"] == 0 || l.serve["web2"] != "old" || r.Why != "" {
		t.Fatalf("%s %q: web2 serves %q after %d undos", r.Step, r.Why, l.serve["web2"], l.calls["web2 undo"])
	}
}

// A unit that cannot be brought back can be left out again, and the end of the
// run names it.
func TestTheEndOfATakeBackNamesAUnitThatKeepsTheNewCertificate(t *testing.T) {
	l, r := stoppedAtWeb2(t)
	r = l.apply(r, Input{Kind: InputTakeBack})
	l.behave["web2"] = "away"
	r = l.drive(r, func(r Run) bool { j := r.job("web2", PhaseUndo); return j != nil && j.Generation > 1 })
	r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "web2", UnitID: "web2", Reason: "it is gone"})
	r = l.finishTakeBack(r)
	if r.Step != StepUndone || !strings.Contains(r.Why, "web2") || !strings.Contains(r.Why, "new certificate") {
		t.Fatalf("%s %q", r.Step, r.Why)
	}
}

// The words that a person approves for leaving a unit out say what becomes of it.
func TestTheWordsForLeavingAUnitOutAreTrue(t *testing.T) {
	l := newLab(t, testPlan())
	l.behave["fw"] = "away"
	r := l.drive(l.start(), func(r Run) bool { j := r.job("fw", PhaseAdd); return j != nil && j.Generation > 1 })
	if words := r.LeaveOutWords("web2"); !strings.Contains(words, "keeps the old certificate") {
		t.Errorf("a server that was not asked yet: %q", words)
	}
	if words := r.LeaveOutWords("fw"); !strings.Contains(words, "may already hold") {
		t.Errorf("a firewall that was asked: %q", words)
	}
	r = l.apply(r, Input{Kind: InputTakeBack})
	if words := r.LeaveOutWords("fw"); !strings.Contains(words, "not taken back") {
		t.Errorf("during a take-back: %q", words)
	}
}
