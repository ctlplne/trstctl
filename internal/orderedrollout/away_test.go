// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"slices"
	"testing"
	"time"
)

// A firewall is away for 35 days. The run waits, clients keep their sessions,
// people are reminded as the end of the old certificate comes nearer, and the
// run finishes when the firewall is back.
func TestARunThatWaitsForWeeksRemindsAndThenFinishes(t *testing.T) {
	const day = 24 * time.Hour
	l := newLab(t, testPlan())
	l.behave["fw"] = "away"
	r := l.start()
	r.Old.NotAfter = t0.Add(40 * day)
	r = l.drive(r, func(r Run) bool { j := r.job("fw", PhaseAdd); return j != nil && j.Why != "" })

	var reminded []int
	for d := 1; d <= 35; d++ {
		l.now = t0.Add(time.Duration(d) * day)
		r = l.apply(r, Input{Kind: InputTick})
		for _, w := range Wanted(l.p, r, l.now) {
			r = l.do(r, w)
		}
		due := 0
		for _, notice := range Notices(l.p, r, r.Waits(l.p), "shop", l.now) {
			due = max(due, notice.Reminder)
		}
		if due != 0 {
			reminded = append(reminded, due)
			r = l.apply(r, Input{Kind: InputReminded, Generation: due})
		}
		l.trafficWorks(r)
		if r.Status != StatusRunning || r.Step != StepAdd || l.serve["web1"] != "old" {
			t.Fatalf("day %d: %s %s, web1 serves %s", d, r.Status, r.Step, l.serve["web1"])
		}
	}
	if !slices.Equal(reminded, []int{30, 14, 7}) {
		t.Fatalf("reminders %v days before the end, want 30, 14 and 7", reminded)
	}

	delete(l.behave, "fw")
	l.now = l.now.Add(time.Hour)
	r = l.drive(r, nil)
	if r.Step != StepDone || l.serve["web1"] != "new" || !slices.Equal(l.held["fw"], []string{"new"}) {
		t.Fatalf("%s %s, web1 %s, fw %v", r.Step, r.Why, l.serve["web1"], l.held["fw"])
	}
}
