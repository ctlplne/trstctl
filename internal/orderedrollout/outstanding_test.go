// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"errors"
	"strings"
	"testing"
)

// An agent can take a job and answer it before the control plane marked it as
// sent. That answer counts: the job is closed, and no second one comes.
func TestAnAnswerBeforeTheJobIsMarkedSentCounts(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.start()
	next := l.apply(r, Input{Kind: InputAnswer, DestinationID: "web1", Phase: PhaseCheck, Generation: 1,
		Report: &Report{Answer: &Answer{Units: []Unit{{ID: "web1", State: UnitDone}}}}})
	if j := next.job("web1", PhaseCheck); j.State != JobDone {
		t.Fatalf("check of web1 = %s, want done", j.State)
	}
	if after := l.apply(next, Input{Kind: InputSent, DestinationID: "web1", Phase: PhaseCheck, Generation: 1}); after.job("web1", PhaseCheck).State != JobDone {
		t.Fatal("marking the answered job as sent reopened it")
	}
}

// A key home whose renewal job ended for good is tried again with a new key
// while nothing serves the new certificate, and everything added is taken back
// first.
func TestRetryAfterTheRenewalJobClosedMakesANewKey(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.start()
	done := func(id string, phase Phase) {
		j := r.job(id, phase)
		if j == nil {
			t.Fatalf("no job %s %s at %s", id, phase, r.Step)
		}
		in := Input{Kind: InputAnswer, DestinationID: id, Phase: phase, Generation: j.Generation,
			Report: &Report{Answer: &Answer{Units: []Unit{{ID: id, State: UnitDone}}}}}
		if phase == phaseOffer {
			in.Report = &Report{Offer: []byte(`{}`)}
		}
		r = l.apply(r, in)
	}
	toKey := func() {
		for _, id := range []string{"web1", "fw", "web2"} {
			if j := r.job(id, PhaseCheck); j.State != JobDone {
				done(id, PhaseCheck)
			}
		}
		for _, id := range []string{"fw", "web2"} {
			if j := r.job(id, phaseOffer); j.State != JobDone {
				done(id, phaseOffer)
			}
		}
		if r.Step != StepKey {
			t.Fatalf("at %s, want key", r.Step)
		}
	}
	toKey()
	r = l.apply(r, Input{Kind: InputIssued, Certificate: &Certificate{Fingerprint: "new"}, Copied: []string{"fw", "web2"}})
	done("fw", PhaseAdd)
	if r.Step != StepSwitch || r.job("web1", PhaseSwitch) == nil {
		t.Fatalf("at %s, want the key home to switch", r.Step)
	}
	keyGeneration := r.job("web1", phaseKey).Generation
	r = l.apply(r, Input{Kind: InputKeyFailed, Reason: "the reload failed"})
	r = l.apply(r, Input{Kind: InputKeyClosed})
	if r.Status != StatusStopped || !strings.Contains(r.Next, "new key") {
		t.Fatalf("%s: %q", r.Status, r.Next)
	}
	r = l.apply(r, Input{Kind: InputRetry})
	if r.Step != StepUndo {
		t.Fatalf("at %s, want what was added to be taken back first", r.Step)
	}
	done("web1", PhaseUndo)
	done("fw", PhaseUndo)
	if r.Step != StepCheck || r.New != nil || r.job("fw", phaseOffer) == nil {
		t.Fatalf("at %s, want to start over with a new offer of the firewall", r.Step)
	}
	toKey()
	if j := r.job("web1", phaseKey); j.State != JobWanted || j.Generation <= keyGeneration {
		t.Fatalf("key job = %+v, want a later generation than %d", j, keyGeneration)
	}

	// After a server has switched, a retry cannot help and is not offered.
	r = l.apply(r, Input{Kind: InputIssued, Certificate: &Certificate{Fingerprint: "newer"}, Copied: []string{"fw", "web2"}})
	done("fw", PhaseAdd)
	r = l.apply(r, Input{Kind: InputKeyInstalled})
	done("web2", PhaseSwitch)
	r.Switched = append(r.Switched, "web2")
	r.Step, r.Status = StepSwitch, StatusStopped
	r.job("web1", PhaseSwitch).State = JobStopped
	r = l.apply(r, Input{Kind: InputKeyClosed})
	if strings.Contains(r.Next, "and retry") || !strings.Contains(r.Next, "take the run back") {
		t.Fatalf("next = %q", r.Next)
	}
	if _, err := Apply(l.p, r, Input{Kind: InputRetry}, l.now); !errors.Is(err, ErrNotNow) {
		t.Fatalf("retry after a switch = %v, want refused", err)
	}
}
