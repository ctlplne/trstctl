// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The largest order, with units that say as much as they may, is recorded in events
// that the history takes: each record carries only what changed, within a budget.
func TestTheLargestOrderIsRecordedInEventsThatFit(t *testing.T) {
	long := strings.Repeat("x", maxText)
	p := Plan{ID: "ro", Name: "largest", IdentityID: "i", KeyHome: "d00", Overlap: MaxOverlap}
	stage := Stage{Mode: ModeServe, Together: true}
	beside := Stage{Mode: ModeBeside}
	for i := range MaxDestinations {
		d := target(fmt.Sprintf("d%02d", i), i > 0)
		if i%2 == 0 {
			stage.Destinations = append(stage.Destinations, d)
		} else {
			beside.Destinations = append(beside.Destinations, d)
		}
	}
	p.Stages = []Stage{beside, stage}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	r := Start(p, "run", "schedule", Certificate{Fingerprint: "old"}, false, t0)
	units := make([]Unit, MaxUnits)
	for i := range units {
		units[i] = Unit{ID: fmt.Sprintf("%016d", i), Name: long, Kind: "firewall", Version: "11.1.0", State: UnitDone,
			Active: []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}, Why: long, Next: long, Proof: map[string]string{}}
		for k := range 16 {
			units[i].Proof[fmt.Sprintf("%s%d", long[:490], k)] = long
		}
	}
	largest, records := 0, 0
	for _, d := range p.Destinations() {
		job := r.job(d.TargetID, PhaseCheck)
		job.State = JobSent
		before := r
		next, err := Apply(p, r, Input{Kind: InputAnswer, DestinationID: d.TargetID, Phase: PhaseCheck, Generation: job.Generation,
			Report: &Report{Answer: &Answer{Units: slices.Clone(units)}}}, t0)
		if err != nil {
			t.Fatal(err)
		}
		r = next
		delta, kept := SinceLast(before, r)
		raw, err := json.Marshal([]any{p, delta, kept})
		if err != nil {
			t.Fatal(err)
		}
		largest, records = max(largest, len(raw)), records+1
		back := delta.Clone()
		Restore(before, &back, kept)
		if got, want := unitCount(back), unitCount(r); got != want {
			t.Fatalf("%d units after putting a record together, want %d", got, want)
		}
	}
	state, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d records, largest %d KiB; the whole state after the check is %d KiB", records, largest>>10, len(state)>>10)
	if largest > 3<<18 {
		t.Fatalf("a record of %d bytes does not fit an event", largest)
	}
}

func unitCount(r Run) (n int) {
	for _, j := range r.Jobs {
		n += len(j.Units)
	}
	return n
}
