// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Retry never brings back a unit that a person left out, also when the run
// starts over with a new key.
func TestRetryStartingOverKeepsAFirewallLeftOut(t *testing.T) {
	p := testPlan()
	p.Stages[0].Destinations = append(p.Stages[0].Destinations, target("fw2", true))
	l := newLab(t, p)
	l.behave["fw2"] = "away"
	r := l.drive(l.start(), func(r Run) bool { j := r.job("fw2", PhaseAdd); return j != nil && j.Generation > 1 })
	r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "fw2", UnitID: "fw2", Reason: "it was broken into and goes back to its vendor"})
	l.behave["web1"] = "fail"
	r = l.drive(r, nil)
	r = l.apply(r, Input{Kind: InputKeyClosed})
	r = l.apply(r, Input{Kind: InputRetry})

	// The relay of the second firewall is back.
	delete(l.behave, "fw2")
	delete(l.behave, "web1")
	l.held["fw2"], l.asked = []string{"old"}, nil
	for range 60 {
		if r.Step.Over() || slices.Contains(l.asked, "fw2 add") {
			break
		}
		work := Wanted(p, r, l.now)
		if len(work) == 0 {
			l.now = l.now.Add(time.Hour)
			r = l.apply(r, Input{Kind: InputTick})
			continue
		}
		r = l.do(r, work[0])
	}
	if slices.Contains(l.asked, "fw2 add") {
		t.Errorf("the firewall that a person left out of this run is given the new certificate and its key: it holds %v", l.held["fw2"])
	}
}

// The same for one member of a pair.
func TestRetryStartingOverKeepsAPairMemberLeftOut(t *testing.T) {
	p := testPlan()
	l := newLab(t, p)
	r := l.start()
	answer := func(phase Phase, units ...Unit) {
		r = l.apply(r, Input{Kind: InputSent, DestinationID: "fw", Phase: phase, Generation: r.job("fw", phase).Generation})
		r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "fw", Phase: phase, Generation: r.job("fw", phase).Generation, Report: &Report{Answer: &Answer{Units: units}}})
	}
	pass := func(until func(Run) bool) {
		for range 80 {
			if until(r) || r.Status != StatusRunning {
				return
			}
			work := Wanted(p, r, l.now)
			if len(work) == 0 {
				l.now = l.now.Add(time.Hour)
				r = l.apply(r, Input{Kind: InputTick})
				continue
			}
			w := work[0]
			if w.DestinationID != "fw" || w.Kind != WorkStep {
				r = l.do(r, w)
				continue
			}
			units := []Unit{{ID: "B", State: UnitDone}}
			if len(r.LeftOutUnits("fw")) == 0 {
				units = append(units, Unit{ID: "A", State: UnitDone})
			}
			answer(w.Phase, units...)
		}
	}
	pass(func(r Run) bool { return r.Step == StepAdd })
	answer(PhaseAdd, Unit{ID: "A", State: UnitRefused, Why: "not connected"}, Unit{ID: "B", State: UnitDone})
	r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "fw", UnitID: "A", Reason: "it was broken into"})
	l.behave["web1"] = "fail"
	pass(func(r Run) bool { return false })
	r = l.apply(r, Input{Kind: InputKeyClosed})
	r = l.apply(r, Input{Kind: InputRetry})
	delete(l.behave, "web1")
	pass(func(r Run) bool { return r.Step == StepAdd })
	var asked []string
	for _, u := range r.job("fw", PhaseCheck).Units {
		if !slices.Contains(r.LeftOutUnits("fw"), u.ID) {
			asked = append(asked, u.ID)
		}
	}
	if r.Step == StepAdd && slices.Contains(asked, "A") {
		t.Errorf("the step with the new key names A, which a person left out of this run")
	}
}

// A pause ends only when a person resumes, whatever answers come in.
func TestAnswerOfTheKeyHomeDoesNotEndAPause(t *testing.T) {
	p := testPlan()
	for _, at := range []Step{StepKey, StepSwitch} {
		l := newLab(t, p)
		r := l.drive(l.start(), func(r Run) bool {
			j := r.keyJob(p)
			return r.Step == at && j != nil && j.State == JobWanted
		})
		// The key home has taken its job.
		phase := phaseKey
		if at == StepSwitch {
			phase = PhaseSwitch
		}
		r = l.apply(r, Input{Kind: InputSent, DestinationID: "web1", Phase: phase, Generation: r.job("web1", phase).Generation})
		r = l.apply(r, Input{Kind: InputPause})
		if at == StepKey {
			r = l.apply(r, Input{Kind: InputIssued, Certificate: &Certificate{Fingerprint: "new", NotAfter: t0.Add(90 * 24 * time.Hour)}, Copied: []string{"fw", "web2"}})
		} else {
			r = l.apply(r, Input{Kind: InputKeyInstalled})
		}
		work := Wanted(p, r, l.now)
		if r.Status == StatusRunning && len(work) > 0 {
			t.Errorf("nobody resumed the run, and it sends %s %s to %s, with the private key", work[0].Kind, work[0].Phase, work[0].DestinationID)
		}
	}
}

// A run that one server stopped keeps saying so when the key home answers later.
func TestAnswerOfTheKeyHomeDoesNotHideAStop(t *testing.T) {
	p := testPlan()
	p.Stages[1].Together = true
	l := newLab(t, p)
	r := l.drive(l.start(), func(r Run) bool { return r.Step == StepSwitch && r.job("web2", PhaseSwitch) != nil })
	r = l.apply(r, Input{Kind: InputSent, DestinationID: "web1", Phase: PhaseSwitch, Generation: r.job("web1", PhaseSwitch).Generation})
	r = l.apply(r, Input{Kind: InputSent, DestinationID: "web2", Phase: PhaseSwitch, Generation: r.job("web2", PhaseSwitch).Generation})
	r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "web2", Phase: PhaseSwitch, Generation: r.job("web2", PhaseSwitch).Generation,
		Report: &Report{Answer: &Answer{Units: []Unit{{ID: "web2", State: UnitRefused, Why: "the disk is full"}}}}})
	r = l.apply(r, Input{Kind: InputKeyInstalled})
	_, err := Apply(p, r, Input{Kind: InputRetry}, l.now)
	if r.Status == StatusRunning && len(Wanted(p, r, l.now)) == 0 && err != nil {
		t.Errorf("the run says that it runs, nothing is wanted, web2 is not switched, and Retry is refused")
	}
}

// What stops beneath a pause shows when the person resumes, and not before.
func TestAStopDuringAPauseShowsAtResume(t *testing.T) {
	p := testPlan()
	p.Stages[1].Together = true
	l := newLab(t, p)
	r := l.drive(l.start(), func(r Run) bool { return r.Step == StepSwitch && r.job("web2", PhaseSwitch) != nil })
	sent := r.job("web2", PhaseSwitch).Generation
	r = l.apply(r, Input{Kind: InputSent, DestinationID: "web2", Phase: PhaseSwitch, Generation: sent})
	r = l.apply(r, Input{Kind: InputPause})
	r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "web2", Phase: PhaseSwitch, Generation: sent,
		Report: &Report{Answer: &Answer{Units: []Unit{{ID: "web2", State: UnitRefused, Why: "the disk is full"}}}}})
	if r.Status != StatusPaused || !strings.Contains(r.Why, "the disk is full") {
		t.Fatalf("a refusal during a pause: %s %q", r.Status, r.Why)
	}
	r = l.apply(r, Input{Kind: InputKeyInstalled})
	if r.Status != StatusPaused {
		t.Fatalf("the key home ended the pause: %s %q", r.Status, r.Why)
	}
	r = l.apply(r, Input{Kind: InputResume})
	if r.Status != StatusStopped || !strings.Contains(r.Why, "the disk is full") {
		t.Fatalf("after resume: %s %q", r.Status, r.Why)
	}
	if _, err := Apply(p, r, Input{Kind: InputRetry}, l.now); err != nil {
		t.Fatal(err)
	}
}
