// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)

// lab is the outside world of a run: destinations that hold or serve
// certificates in memory, some of them slow, away, refusing or untruthful.
type lab struct {
	t     *testing.T
	p     Plan
	now   time.Time
	held  map[string][]string // beside destination: certificates in its rule
	serve map[string]string   // serve destination: certificate that it serves
	// behavior by destination: "slow", "away", "refuse", "fail", "lie"
	behave map[string]string
	asked  []string // "destination phase" in the order in which they were done
	calls  map[string]int
	revoke int
	closed int
}

func target(id string, copyKey bool) Target {
	return Target{TargetID: id, TargetName: id, Copy: copyKey, AgentID: "agent-" + id}
}

func testPlan() Plan {
	return Plan{ID: "ro", Revision: 1, Name: "shop", IdentityID: "ident", KeyHome: "web1",
		Stages: []Stage{
			{Mode: ModeBeside, Destinations: []Target{target("fw", true)}},
			{Mode: ModeServe, Destinations: []Target{target("web1", false), target("web2", true)}},
		},
		Overlap: 24 * time.Hour, CompromiseOverlap: time.Minute,
		Observe: &Observe{Address: "shop:443", ServerName: "shop"},
	}
}

func newLab(t *testing.T, p Plan) *lab {
	l := &lab{t: t, p: p, now: t0, held: map[string][]string{}, serve: map[string]string{}, behave: map[string]string{}, calls: map[string]int{}}
	for _, stage := range p.Stages {
		for _, d := range stage.Destinations {
			if stage.Mode == ModeBeside {
				l.held[d.TargetID] = []string{"old"}
			} else {
				l.serve[d.TargetID] = "old"
			}
		}
	}
	return l
}

func (l *lab) start() Run {
	if err := l.p.Validate(); err != nil {
		l.t.Fatalf("plan: %v", err)
	}
	return Start(l.p, "run", "schedule", Certificate{Fingerprint: "old", NotAfter: t0.Add(20 * 24 * time.Hour)}, false, l.now)
}

func (l *lab) apply(r Run, in Input) Run {
	l.t.Helper()
	next, err := Apply(l.p, r, in, l.now)
	if err != nil {
		l.t.Fatalf("apply %s: %v", in.Kind, err)
	}
	return next
}

// trafficWorks is what a client sees: each server's certificate is in the rule of
// every firewall that was not left out.
func (l *lab) trafficWorks(r Run) {
	l.t.Helper()
	for fw, certs := range l.held {
		if len(r.LeftOutUnits(fw)) > 0 {
			continue
		}
		for server, cert := range l.serve {
			if !slices.Contains(certs, cert) {
				l.t.Fatalf("step %s: %s serves %q, which %s does not hold %v", r.Step, server, cert, fw, certs)
			}
		}
	}
}

// do carries out one piece of work and returns the run after the answer.
func (l *lab) do(r Run, w Work) Run {
	l.t.Helper()
	sent := Input{Kind: InputSent, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation}
	answer := func(r Run, rep Report) Run {
		return l.apply(r, Input{Kind: InputAnswer, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation, Report: &rep})
	}
	switch w.Kind {
	case WorkRevoke:
		l.revoke++
		return l.apply(r, Input{Kind: InputRevoked})
	case WorkForget:
		l.asked = append(l.asked, w.DestinationID+" forget")
		return r
	case WorkCleaned:
		return l.apply(r, Input{Kind: InputCleaned})
	case WorkClose:
		l.closed++
		return l.apply(r, Input{Kind: InputClosed})
	}
	r = l.apply(r, sent)
	l.calls[w.DestinationID+" "+string(w.Phase)]++
	behave := l.behave[w.DestinationID]
	switch w.Kind {
	case WorkOffer:
		return answer(r, Report{Offer: json.RawMessage(`{"key":"x"}`)})
	case WorkRenew:
		copies := []string{}
		for _, d := range l.p.Copies() {
			copies = append(copies, d.TargetID)
		}
		return l.apply(r, Input{Kind: InputIssued, Certificate: &Certificate{Fingerprint: "new", NotAfter: t0.Add(90 * 24 * time.Hour)}, Copied: copies})
	case WorkRelease:
		if behave == "fail" {
			return l.apply(r, Input{Kind: InputKeyFailed, Reason: "the reload failed"})
		}
		l.serve[w.DestinationID] = "new"
		l.asked = append(l.asked, w.DestinationID+" "+string(w.Phase))
		return l.apply(r, Input{Kind: InputKeyInstalled})
	case WorkObserve:
		return answer(r, Report{Probe: &Probe{Fingerprint: l.serve["web1"]}})
	}
	if w.Phase != PhaseCheck {
		switch behave {
		case "refuse":
			return answer(r, Report{Answer: &Answer{Units: []Unit{{ID: w.DestinationID, State: UnitRefused, Why: "another administrator changed the rule"}}}})
		case "fail":
			return answer(r, Report{Answer: &Answer{Units: []Unit{{ID: w.DestinationID, State: UnitFailed, Why: "the commit failed"}}}})
		case "away":
			return answer(r, Report{Answer: &Answer{Again: time.Minute, Units: []Unit{{ID: w.DestinationID, State: UnitWaiting, Why: "not connected"}}}})
		case "slow":
			if l.calls[w.DestinationID+" "+string(w.Phase)] < 3 {
				return answer(r, Report{Answer: &Answer{Units: []Unit{{ID: w.DestinationID, State: UnitWorking}}}})
			}
		}
	}
	if behave != "lie" {
		switch w.Phase {
		case PhaseAdd:
			l.held[w.DestinationID] = []string{"old", "new"}
		case PhaseSwitch:
			l.serve[w.DestinationID] = "new"
		case PhaseRemove:
			l.held[w.DestinationID] = []string{"new"}
		case PhaseUndo:
			if _, beside := l.held[w.DestinationID]; beside {
				l.held[w.DestinationID] = []string{"old"}
			} else {
				l.serve[w.DestinationID] = "old"
			}
		}
	}
	l.asked = append(l.asked, w.DestinationID+" "+string(w.Phase))
	return answer(r, Report{Answer: &Answer{Units: []Unit{{ID: w.DestinationID, State: UnitDone}}}})
}

// drive lets the run go on until it ends, stops, or until reports done. It passes
// time when nothing is due.
func (l *lab) drive(r Run, until func(Run) bool) Run {
	l.t.Helper()
	for range 400 {
		if !l.lies() {
			l.trafficWorks(r)
		}
		if r.Step.Over() || r.Status != StatusRunning || (until != nil && until(r)) {
			return r
		}
		work := Wanted(l.p, r, l.now)
		if len(work) == 0 {
			l.now = l.now.Add(time.Minute)
			r = l.apply(r, Input{Kind: InputTick})
			if r.Step == StepOverlap {
				l.now = r.OverlapUntil
				r = l.apply(r, Input{Kind: InputTick})
			}
			continue
		}
		r = l.do(r, work[0])
	}
	return r
}

func (l *lab) lies() bool {
	for _, b := range l.behave {
		if b == "lie" {
			return true
		}
	}
	return false
}

// forgets lets an ended run tell its agents.
func (l *lab) forgets(r Run) (Run, []string) {
	l.t.Helper()
	var told []string
	for _, w := range Wanted(l.p, r, l.now) {
		if w.Kind == WorkForget {
			told = append(told, w.DestinationID)
		}
		r = l.do(r, w)
	}
	return r, told
}

func at(step Step) func(Run) bool { return func(r Run) bool { return r.Step == step } }

func TestRunGoesInOrderAndKeepsTrafficWorking(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), nil)
	if r.Step != StepDone {
		t.Fatalf("step %s status %s why %q", r.Step, r.Status, r.Why)
	}
	want := []string{"fw check", "web1 check", "web2 check", "fw add", "web1 switch", "web2 switch", "fw observe", "fw remove"}
	if !slices.Equal(l.asked, want) {
		t.Fatalf("order %v, want %v", l.asked, want)
	}
	if l.revoke != 0 || l.closed != 1 || l.held["fw"][0] != "new" {
		t.Fatalf("revoke %d closed %d held %v", l.revoke, l.closed, l.held)
	}
}

func TestOverlapWaitsForItsTime(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepOverlap))
	start := l.now
	l.drive(r, at(StepRemove))
	if got := l.now.Sub(start); got < 24*time.Hour-time.Minute {
		t.Fatalf("removed after %s", got)
	}
}

func TestOldCertificateEndingEndsTheOverlap(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepOverlap))
	l.now = r.Old.NotAfter.Add(-time.Hour)
	r.OverlapUntil = r.Old.NotAfter.Add(24 * time.Hour)
	r = l.apply(r, Input{Kind: InputTick})
	if !r.OverlapUntil.Equal(r.Old.NotAfter) {
		t.Fatalf("overlap until %s, old ends %s", r.OverlapUntil, r.Old.NotAfter)
	}
	l.now = r.Old.NotAfter
	if r = l.apply(r, Input{Kind: InputTick}); r.Step != StepRemove {
		t.Fatalf("step %s", r.Step)
	}
}

func TestSlowAndAwayUnitsAreAskedAgain(t *testing.T) {
	l := newLab(t, testPlan())
	l.behave["fw"] = "slow"
	if r := l.drive(l.start(), nil); r.Step != StepDone {
		t.Fatalf("slow: %s %s %q", r.Step, r.Status, r.Why)
	}
	l = newLab(t, testPlan())
	l.behave["fw"] = "away"
	r := l.drive(l.start(), func(r Run) bool {
		return r.Step == StepAdd && r.job("fw", PhaseAdd) != nil && r.job("fw", PhaseAdd).Generation > 20
	})
	if r.Status != StatusRunning || r.Step != StepAdd || !strings.Contains(r.job("fw", PhaseAdd).Why, "not connected") {
		t.Fatalf("away: %s %s %+v", r.Step, r.Status, r.job("fw", PhaseAdd))
	}
	if l.serve["web1"] != "old" {
		t.Fatal("a server was switched while the firewall was away")
	}
	delete(l.behave, "fw")
	if r = l.drive(r, nil); r.Step != StepDone {
		t.Fatalf("back: %s %s %q", r.Step, r.Status, r.Why)
	}
}

func TestFailuresStopWithTrafficWorkingAndRetry(t *testing.T) {
	cases := []struct {
		destination, behave string
		step                Step
		calls               int
	}{
		{"fw", "refuse", StepAdd, 1},
		{"fw", "fail", StepAdd, maxAttempts},
		{"web1", "fail", StepSwitch, 1},
		{"web2", "refuse", StepSwitch, 1},
		{"web2", "fail", StepSwitch, maxAttempts},
	}
	for _, c := range cases {
		t.Run(c.destination+" "+c.behave, func(t *testing.T) {
			l := newLab(t, testPlan())
			l.behave[c.destination] = c.behave
			r := l.drive(l.start(), nil)
			if r.Status != StatusStopped || r.Step != c.step || r.Why == "" || r.Next == "" {
				t.Fatalf("%s %s %q", r.Step, r.Status, r.Why)
			}
			phase := PhaseAdd
			if c.step == StepSwitch {
				phase = PhaseSwitch
			}
			if got := l.calls[c.destination+" "+string(phase)]; got != c.calls {
				t.Fatalf("asked %d times, want %d", got, c.calls)
			}
			if len(Wanted(l.p, r, l.now.Add(time.Hour))) != 0 {
				t.Fatal("a stopped run wants work")
			}
			delete(l.behave, c.destination)
			r = l.apply(r, Input{Kind: InputRetry})
			if r = l.drive(r, nil); r.Step != StepDone {
				t.Fatalf("after retry: %s %s %q", r.Step, r.Status, r.Why)
			}
		})
	}
}

func TestUntruthfulDestinationIsCaughtByTheFreshConnection(t *testing.T) {
	l := newLab(t, testPlan())
	l.behave["web2"] = "lie"
	l.behave["web1"] = ""
	p := l.p
	p.Stages[1].Destinations[0], p.Stages[1].Destinations[1] = p.Stages[1].Destinations[1], p.Stages[1].Destinations[0]
	l = newLab(t, p)
	r := l.start()
	r = l.drive(r, at(StepObserve))
	l.serve["web1"] = "old" // the server says it was switched and was not
	r = l.drive(r, nil)
	if r.Status != StatusStopped || r.Step != StepObserve || !strings.Contains(r.Why, "not the new certificate") {
		t.Fatalf("%s %s %q", r.Step, r.Status, r.Why)
	}
	if !slices.Contains(l.held["fw"], "old") {
		t.Fatal("the old certificate left although the new one was not seen")
	}
}

func TestTakeBackFromEveryStep(t *testing.T) {
	for _, step := range []Step{StepCheck, StepKey, StepAdd, StepSwitch, StepObserve, StepOverlap, StepRemove} {
		t.Run(string(step), func(t *testing.T) {
			l := newLab(t, testPlan())
			r := l.drive(l.start(), at(step))
			if r.Step != step {
				t.Fatalf("did not reach %s, at %s", step, r.Step)
			}
			// Work that is on its way when the person decides may have happened.
			if work := Wanted(l.p, r, l.now); len(work) > 0 && work[0].Phase == PhaseRemove {
				r = l.apply(r, Input{Kind: InputSent, DestinationID: work[0].DestinationID, Phase: work[0].Phase, Generation: work[0].Generation})
				l.held["fw"] = []string{"old", "new"}
			}
			r = l.apply(r, Input{Kind: InputTakeBack})
			r = l.drive(r, nil)
			if r.Step != StepUndone {
				t.Fatalf("%s %s %q", r.Step, r.Status, r.Why)
			}
			if l.serve["web1"] != "old" || l.serve["web2"] != "old" || !slices.Equal(l.held["fw"], []string{"old"}) {
				t.Fatalf("serve %v held %v", l.serve, l.held)
			}
		})
	}
}

func TestTakeBackWhileAServerSwitches(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), func(r Run) bool { return r.job("web1", PhaseSwitch) != nil })
	r = l.apply(r, Input{Kind: InputSent, DestinationID: "web1", Phase: PhaseSwitch, Generation: 1})
	l.serve["web1"] = "new" // done, but the report is not in yet
	r = l.apply(r, Input{Kind: InputTakeBack})
	if r = l.drive(r, nil); r.Step != StepUndone || l.serve["web1"] != "old" {
		t.Fatalf("%s %v", r.Step, l.serve)
	}
}

func TestLeaveOutAnOfflineFirewall(t *testing.T) {
	p := testPlan()
	p.Stages[0].Destinations = append(p.Stages[0].Destinations, target("fw2", true))
	l := newLab(t, p)
	l.behave["fw2"] = "away"
	r := l.drive(l.start(), func(r Run) bool { j := r.job("fw2", PhaseAdd); return j != nil && j.Generation > 1 })
	if _, err := Apply(l.p, r, Input{Kind: InputLeaveOut, DestinationID: "fw2", UnitID: "fw2"}, l.now); !errors.Is(err, ErrNotNow) {
		t.Fatalf("left out without a reason: %v", err)
	}
	r = l.apply(r, Input{Kind: InputLeaveOut, DestinationID: "fw2", UnitID: "fw2", Reason: "in repair"})
	delete(l.held, "fw2")
	if r = l.drive(r, nil); r.Step != StepDone || len(r.LeftOut) != 1 {
		t.Fatalf("%s %s %q", r.Step, r.Status, r.Why)
	}
}

func TestPauseResume(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepAdd))
	r = l.apply(r, Input{Kind: InputPause})
	if len(Wanted(l.p, r, l.now)) != 0 {
		t.Fatal("a paused run wants work")
	}
	if _, err := Apply(l.p, r, Input{Kind: InputRetry}, l.now); !errors.Is(err, ErrNotNow) {
		t.Fatalf("retry of a paused run: %v", err)
	}
	r = l.apply(r, Input{Kind: InputResume})
	if r = l.drive(r, nil); r.Step != StepDone {
		t.Fatal(r.Step, r.Why)
	}
}

func TestLateAndRepeatedAnswersChangeNothing(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepSwitch))
	stale := Input{Kind: InputAnswer, DestinationID: "fw", Phase: PhaseAdd, Generation: 1,
		Report: &Report{Error: "too late"}}
	if got := l.apply(r, stale); got.Sequence != r.Sequence || got.Status != StatusRunning {
		t.Fatalf("a late answer changed the run: %+v", got)
	}
	if got := l.apply(r, Input{Kind: InputTick}); got.Sequence != r.Sequence {
		t.Fatal("a tick without effect was counted")
	}
}

func TestOvertakenAndCompromised(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepKey))
	if got := l.apply(r, Input{Kind: InputOvertaken}); got.Step != StepEnded {
		t.Fatalf("a run that changed nothing: %s", got.Step)
	}
	r = l.drive(r, at(StepSwitch))
	if got := l.apply(r, Input{Kind: InputOvertaken}); got.Step != StepSwitch {
		t.Fatalf("a run that changes things goes on: %s", got.Step)
	}
	r = l.apply(r, Input{Kind: InputCompromise})
	r = l.drive(r, at(StepOverlap))
	if r.OverlapUntil.Sub(l.now) > time.Minute {
		t.Fatalf("overlap for a compromise: %s", r.OverlapUntil.Sub(l.now))
	}
	work := Wanted(l.p, r, l.now)
	if len(work) != 1 || work[0].Kind != WorkRevoke {
		t.Fatalf("revocation follows the switch: %+v", work)
	}
	if r = l.drive(r, nil); r.Step != StepDone || l.revoke != 1 {
		t.Fatal(r.Step, l.revoke)
	}
}

func TestOvertakenDuringOverlapRemovesAtOnce(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepOverlap))
	if r = l.apply(r, Input{Kind: InputOvertaken}); r.Step != StepRemove {
		t.Fatal(r.Step)
	}
}

func TestRevokeOnlyWhenTheRolloutSaysSo(t *testing.T) {
	p := testPlan()
	p.RevokeOld = true
	l := newLab(t, p)
	if r := l.drive(l.start(), nil); r.Step != StepDone || l.revoke != 1 || l.closed != 1 {
		t.Fatal(r.Step, l.revoke, l.closed)
	}
}

func TestEndStopsAsking(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepAdd))
	r = l.apply(r, Input{Kind: InputEnd})
	if r.Step != StepEnded {
		t.Fatal(r.Step)
	}
	for _, w := range Wanted(l.p, r, l.now) {
		if w.Kind != WorkForget && w.Kind != WorkCleaned {
			t.Fatalf("an ended run asks for %+v", w)
		}
	}
	if _, err := Apply(l.p, r, Input{Kind: InputTakeBack}, l.now); !errors.Is(err, ErrNotNow) {
		t.Fatal(err)
	}
}

func TestReminders(t *testing.T) {
	l := newLab(t, testPlan())
	l.behave["fw"] = "refuse"
	r := l.drive(l.start(), nil)
	if ReminderDue(r, r.StoppedAt, l.now) != 0 {
		t.Fatal("a reminder right after the first notice")
	}
	for _, want := range []int{14, 7, 3, 1} {
		at := r.Old.NotAfter.Add(-time.Duration(want)*24*time.Hour + time.Minute)
		if got := ReminderDue(r, r.StoppedAt, at); got != want {
			t.Fatalf("at %d days: %d", want, got)
		}
		l.now = at
		r = l.apply(r, Input{Kind: InputReminded, Generation: want})
		if ReminderDue(r, r.StoppedAt, at) != 0 {
			t.Fatal("told twice")
		}
	}
}

func TestPlanRules(t *testing.T) {
	bad := map[string]func(*Plan){
		"key home must serve":   func(p *Plan) { p.KeyHome = "fw" },
		"copy must be named":    func(p *Plan) { p.Stages[0].Destinations[0].Copy = false },
		"destination twice":     func(p *Plan) { p.Stages[1].Destinations[1] = target("web1", false) },
		"nothing serves":        func(p *Plan) { p.Stages = p.Stages[:1] },
		"overlap too long":      func(p *Plan) { p.Overlap = 31 * 24 * time.Hour },
		"compromise longer":     func(p *Plan) { p.CompromiseOverlap = 48 * time.Hour },
		"key home not included": func(p *Plan) { p.KeyHome = "nowhere" },
	}
	for name, change := range bad {
		p := testPlan()
		change(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEveryEndTellsTheAgentsToForget(t *testing.T) {
	ends := map[string]func(*lab) Run{
		"done": func(l *lab) Run { return l.drive(l.start(), nil) },
		"taken back": func(l *lab) Run {
			return l.drive(l.apply(l.drive(l.start(), at(StepAdd)), Input{Kind: InputTakeBack}), nil)
		},
		"ended": func(l *lab) Run { return l.apply(l.drive(l.start(), at(StepSwitch)), Input{Kind: InputEnd}) },
		"overtaken": func(l *lab) Run {
			return l.apply(l.drive(l.start(), at(StepKey)), Input{Kind: InputOvertaken})
		},
	}
	for name, end := range ends {
		l := newLab(t, testPlan())
		r, told := l.forgets(end(l))
		slices.Sort(told)
		if !slices.Equal(told, []string{"fw", "web1", "web2"}) {
			t.Errorf("%s: told %v", name, told)
		}
		if !r.Cleaned || len(Wanted(l.p, r, l.now)) != 0 {
			t.Errorf("%s: asks again", name)
		}
	}
}

func TestLostCopiesEndARunThatServesNothingAndStopOneThatDoes(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepAdd))
	if got := l.apply(r, Input{Kind: InputKeyLost}); got.Step != StepEnded {
		t.Fatal(got.Step)
	}
	r = l.drive(r, func(r Run) bool { return r.job("web2", PhaseSwitch) != nil })
	if got := l.apply(r, Input{Kind: InputKeyLost}); got.Status != StatusStopped || got.Step != StepSwitch {
		t.Fatal(got.Step, got.Status)
	}
	r = l.drive(r, at(StepOverlap))
	if got := l.apply(r, Input{Kind: InputKeyLost}); got.Sequence != r.Sequence {
		t.Fatal("after the switch no copy is needed")
	}
}

func TestMissingConsentStopsBeforeAnyOneTimeKey(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.start()
	for _, w := range Wanted(l.p, r, l.now) {
		if w.DestinationID == "web1" {
			r = l.apply(r, Input{Kind: InputSent, DestinationID: "web1", Phase: PhaseCheck, Generation: 1})
			r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "web1", Phase: PhaseCheck, Generation: 1,
				Report: &Report{Error: "this host does not allow a copy of its key", Refused: true}})
		}
	}
	if r.Status != StatusStopped {
		t.Fatal(r.Status)
	}
	for key := range r.Jobs {
		if strings.HasSuffix(key, "/offer") {
			t.Fatal("a one-time key was asked for without the host's consent")
		}
	}
}

func TestWhatAnAgentSaysIsBounded(t *testing.T) {
	l := newLab(t, testPlan())
	r := l.drive(l.start(), at(StepAdd))
	r = l.apply(r, Input{Kind: InputSent, DestinationID: "fw", Phase: PhaseAdd, Generation: 1})
	r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "fw", Phase: PhaseAdd, Generation: 1,
		Report: &Report{Answer: &Answer{Units: []Unit{{ID: "s1", State: UnitRefused, Why: "a\x00\nb" + strings.Repeat("x", 5000)}}}}})
	if len(r.Why) > 600 || strings.ContainsAny(r.Why, "\x00\n") {
		t.Fatalf("%d %q", len(r.Why), r.Why[:40])
	}
}
