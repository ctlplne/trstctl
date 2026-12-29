// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"testing"
	"time"
)

// A destination whose units were all left out is asked nothing more: no step, no
// one-time key and no copy of the private key.
func TestADestinationThatWasLeftOutWholeIsAskedNothing(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		at       Step
	}{
		{"firewall refused by the check", "fw", StepCheck},
		{"server refused by the check", "web2", StepCheck},
		{"firewall that is away", "fw", StepAdd},
		{"server that is away", "web2", StepSwitch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPlan()
			l := newLab(t, p)
			r := l.start()
			if tc.at == StepCheck {
				r = l.apply(r, Input{Kind: InputAnswer, DestinationID: tc.id, Phase: PhaseCheck, Generation: 1,
					Report: &Report{Answer: &Answer{Units: []Unit{{ID: tc.id, State: UnitRefused, Why: "not this one"}}}}})
			} else {
				l.behave[tc.id] = "away"
				r = l.drive(r, func(r Run) bool {
					j := r.job(tc.id, r.phaseOf())
					return r.Step == tc.at && j != nil && j.Generation > 1
				})
			}
			r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: tc.id, UnitID: tc.id, Reason: "it goes back to its vendor"})
			delete(l.held, tc.id)
			delete(l.serve, tc.id)
			for range 200 {
				if r.Step.Over() {
					break
				}
				work := Wanted(p, r, l.now)
				if len(work) == 0 {
					l.now = l.now.Add(25 * time.Hour)
					r = l.apply(r, Input{Kind: InputTick})
					continue
				}
				if w := work[0]; w.DestinationID == tc.id && (w.Kind == WorkStep || w.Kind == WorkOffer) {
					t.Fatalf("the left-out destination is asked at %s: %s %s", r.Step, w.Kind, w.Phase)
				}
				r = l.do(r, work[0])
			}
			if r.Step != StepDone || len(r.LeftOut) != 1 {
				t.Fatalf("%s %s %q", r.Step, r.Status, r.Why)
			}
			for _, d := range r.Copies(p) {
				if d.TargetID == tc.id {
					t.Fatal("a copy of the key is still meant for the left-out destination")
				}
			}
		})
	}
}

// A job that was queued when a unit was left out names that unit still: it is
// replaced by one that does not.
func TestLeavingAUnitOutReplacesTheQueuedJob(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepAdd))
	w := Wanted(l.p, r, l.now)[0]
	r = l.apply(r, Input{Kind: InputSent, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation})
	r.job("fw", PhaseAdd).Units = []Unit{{ID: "a", State: UnitWorking}, {ID: "b", State: UnitWorking}}
	r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "fw", UnitID: "a", Reason: "in repair"})
	if j := r.job("fw", PhaseAdd); j.State != JobWanted || j.Generation == w.Generation {
		t.Fatalf("job = %s generation %d, want a new one after %d", j.State, j.Generation, w.Generation)
	}
}
