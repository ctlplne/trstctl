// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"strings"
	"testing"
	"time"
)

func noticePlan() Plan {
	p := testPlan()
	p.Stages[0].Destinations[0].TargetName = "fw/edge"
	p.Stages[1].Destinations[0].TargetName = "web/one"
	p.Stages[1].Destinations[1].TargetName = "web/two"
	return p
}

func noticeRun(step Step, status Status) Run {
	return Run{ID: "run-7", Step: step, Status: status, Jobs: map[string]*Job{},
		Old: &Certificate{Fingerprint: "old", NotAfter: t0.Add(20 * 24 * time.Hour)}, StoppedAt: t0, WasStopped: true}
}

// Every notice says what failed, where, whether traffic works and what to do.
func TestNoticesSayWhatWhereTrafficAndWhatToDo(t *testing.T) {
	p := noticePlan()
	stopped := noticeRun(StepAdd, StatusStopped)
	stopped.Why = "fw/edge (add): the commit failed"
	stopped.Jobs[JobKey("fw", PhaseAdd)] = &Job{DestinationID: "fw", Phase: PhaseAdd, State: JobStopped}
	atSwitch := noticeRun(StepSwitch, StatusStopped)
	atSwitch.Why = "web/two (switch): the reload failed"
	atSwitch.Jobs[JobKey("web2", PhaseSwitch)] = &Job{DestinationID: "web2", Phase: PhaseSwitch, State: JobStopped}
	waiting := noticeRun(StepAdd, StatusRunning)
	waiting.Jobs[JobKey("fw", PhaseAdd)] = &Job{DestinationID: "fw", Phase: PhaseAdd, State: JobWanted,
		Why: "PA-1: offline", WaitingSince: t0.Add(-2 * time.Hour)}
	done := noticeRun(StepDone, StatusRunning)
	done.LeftOut = []LeftOutUnit{{DestinationID: "fw", UnitID: "PA-2", Name: "PA-2"}}
	back := noticeRun(StepUndone, StatusRunning)
	ended := noticeRun(StepAdd, StatusStopped)
	ended.Old.NotAfter = t0.Add(-time.Hour)

	for name, want := range map[string]struct {
		run     Run
		kind    NoticeKind
		stuck   string
		failing bool
		says    []string
	}{
		"stopped": {stopped, NoticeStopped, "fw", false, []string{"renewal of shop.example.com stopped.", "Fw/edge (add): the commit failed.",
			"Traffic keeps working.", "run-show run-7", "retry, leave one unit out, or take-back"}},
		"a server that failed": {atSwitch, NoticeStopped, "web2", true, []string{"Check web/two now", "could not confirm"}},
		"waiting": {waiting, NoticeWaiting, "fw", false, []string{"is waiting for fw/edge.", "PA-1: offline.",
			"After that the run goes on by itself.", "Traffic keeps working.", "bring the destination back"}},
		"finished": {done, NoticeFinished, "", true, []string{"finished after it had been stopped", "PA-2", "Connections through fw/edge can fail"}},
		"taken back": {back, NoticeTakenBack, "", false, []string{"the old certificate is in service again", "Traffic keeps working.",
			"was not revoked; revoke it", "Automatic renewal of this certificate waits"}},
		"after the old one ended": {ended, NoticeStopped, "", true, []string{"The old certificate has ended"}},
	} {
		got := Notices(p, want.run, want.run.Waits(p), "shop.example.com", t0)
		if len(got) != 1 || got[0].Kind != want.kind || got[0].Failing != want.failing || strings.Join(got[0].Stuck, ",") != want.stuck {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		for _, say := range want.says {
			if !strings.Contains(got[0].Detail, say) {
				t.Errorf("%s does not say %q: %s", name, say, got[0].Detail)
			}
		}
	}
	// News that is not there yet, or is no news.
	young := noticeRun(StepAdd, StatusRunning)
	young.Jobs[JobKey("fw", PhaseAdd)] = &Job{DestinationID: "fw", Phase: PhaseAdd, State: JobWanted, WaitingSince: t0.Add(-time.Minute)}
	quiet := noticeRun(StepDone, StatusRunning)
	quiet.WasStopped = false
	for name, run := range map[string]Run{"a short wait": young, "a run that never stopped": quiet, "an ended run": noticeRun(StepEnded, StatusRunning)} {
		if got := Notices(p, run, run.Waits(p), "shop.example.com", t0); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A reminder says that the run is still stopped, under a key of its own.
	late := noticeRun(StepAdd, StatusStopped)
	first := Notices(p, late, late.Waits(p), "shop", t0)[0]
	week := Notices(p, late, late.Waits(p), "shop", late.Old.NotAfter.Add(-6*24*time.Hour))[0]
	if week.Reminder != 7 || week.Key == first.Key || week.Headline != "Ordered renewal is still stopped" {
		t.Errorf("reminder = %+v after %+v", week, first)
	}
	// So does one about a run that waits; the limit that had passed was in the first notice.
	first = Notices(p, waiting, waiting.Waits(p), "shop", t0)[0]
	week = Notices(p, waiting, waiting.Waits(p), "shop", waiting.Old.NotAfter.Add(-6*24*time.Hour))[0]
	if first.Reminder != 0 || week.Reminder != 7 || week.Key == first.Key || week.Headline != "Ordered renewal is still waiting" ||
		!strings.Contains(week.Detail, "The old certificate stays in service until the run goes on.") {
		t.Errorf("reminder = %+v after %+v", week, first)
	}
}

// A run that once stopped remembers it, and a wait is timed from when it began.
func TestARunRemembersThatItStoppedAndSinceWhenItWaits(t *testing.T) {
	p := testPlan()
	l := newLab(t, p)
	r := l.start()
	r.Step = StepAdd
	r.Jobs = map[string]*Job{JobKey("fw", PhaseAdd): {DestinationID: "fw", Phase: PhaseAdd, State: JobSent, Generation: 1}}
	answer := func(state UnitState) {
		job := r.Jobs[JobKey("fw", PhaseAdd)]
		job.State = JobSent
		r = l.apply(r, Input{Kind: InputAnswer, DestinationID: "fw", Phase: PhaseAdd, Generation: job.Generation,
			Report: &Report{Answer: &Answer{Units: []Unit{{ID: "PA-1", State: state}}}}})
		l.now = l.now.Add(time.Minute)
	}
	answer(UnitWaiting)
	since := r.Jobs[JobKey("fw", PhaseAdd)].WaitingSince
	answer(UnitWaiting)
	if since.IsZero() || !r.Jobs[JobKey("fw", PhaseAdd)].WaitingSince.Equal(since) {
		t.Fatalf("waiting since %v then %v", since, r.Jobs[JobKey("fw", PhaseAdd)].WaitingSince)
	}
	answer(UnitRefused)
	if job := r.Jobs[JobKey("fw", PhaseAdd)]; !job.WaitingSince.IsZero() || !r.WasStopped {
		t.Fatalf("after a refusal: %+v stopped before %v", job, r.WasStopped)
	}
}

// The renewal of a certificate with a rollout starts early enough for the overlap
// and a weekend, and a lifetime that is too short for them is said.
func TestRenewalWindowLeavesTheRunItsTime(t *testing.T) {
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		overlap, life, lead time.Duration
		says                []string
	}{
		"90 days":               {day, 90 * day, 4 * day, []string{"30 days or more before", "enough"}},
		"47 days, long overlap": {10 * day, 47 * day, 13 * day, []string{"enough"}},
		"47 days, three weeks":  {21 * day, 47 * day, 24 * day, []string{"enough"}},
		"6 days":                {day, 6 * day, 4 * day, []string{"4 days or more before", "enough"}},
		"6 days, two day pause": {2 * day, 6 * day, 4 * day, []string{"Too little time", "set overlap_hours to 24 or less", "at least 180 hours"}},
		"2 days":                {day, 2 * day, 32 * time.Hour, []string{"Too little time", "issue certificates that live at least 6 days"}},
	} {
		if got := RenewalLead(c.overlap, c.life); got != c.lead {
			t.Errorf("%s: lead %s, want %s", name, got, c.lead)
		}
		got := WindowSentence(c.overlap, c.life)
		for _, say := range c.says {
			if !strings.Contains(got, say) {
				t.Errorf("%s does not say %q: %s", name, say, got)
			}
		}
	}
}

// Of two people who read the same run, only the first act counts.
func TestAnActOnARunThatChangedIsRefused(t *testing.T) {
	p := testPlan()
	l := newLab(t, p)
	r := l.start()
	r.Sequence = 3
	stopped := l.apply(r, Input{Kind: InputPause, Sequence: 3})
	if _, err := Apply(p, stopped, Input{Kind: InputResume, Sequence: 3}, l.now); err == nil || !strings.Contains(err.Error(), "read it again") {
		t.Fatalf("an act on an old reading = %v", err)
	}
}
