// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"maps"
	"slices"
)

// A run is recorded as an event after each change, and one event holds 1 MiB. The
// largest order has 4800 units, each asked in up to five phases, so a record
// carries the units only of the jobs that changed, and the units of one job are
// kept within a budget.

// maxUnitBytes bounds the units of one destination in one phase, as recorded.
const maxUnitBytes = 384 << 10

// SinceLast returns run without the units of the jobs that hold the same units as
// in before, and the keys of those jobs.
func SinceLast(before, run Run) (Run, []string) {
	out := run.Clone()
	var kept []string
	for _, key := range slices.Sorted(maps.Keys(out.Jobs)) {
		job, was := out.Jobs[key], before.Jobs[key]
		if was == nil || len(job.Units) == 0 || !sameUnits(job.Units, was.Units) {
			continue
		}
		job.Units, kept = nil, append(kept, key)
	}
	return out, kept
}

// Restore gives the jobs named by SinceLast their units back from before.
func Restore(before Run, run *Run, kept []string) {
	for _, key := range kept {
		if job, was := run.Jobs[key], before.Jobs[key]; job != nil && was != nil {
			job.Units = slices.Clone(was.Units)
		}
	}
}

func sameUnits(a, b []Unit) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && string(x) == string(y)
}

func unitBytes(units []Unit) int {
	raw, err := json.Marshal(units)
	if err != nil {
		return maxUnitBytes + 1
	}
	return len(raw)
}

// fit keeps the units of one job within the budget: first without what can be
// looked up on the device, then with shorter texts.
func fit(units []Unit) {
	if unitBytes(units) <= maxUnitBytes {
		return
	}
	for i := range units {
		units[i].Proof = nil
	}
	if unitBytes(units) <= maxUnitBytes {
		return
	}
	for i := range units {
		u := &units[i]
		u.Name, u.Kind, u.Version = cut(u.Name, 64), cut(u.Kind, 32), cut(u.Version, 32)
		u.Why, u.Next = cut(u.Why, 120), cut(u.Next, 120)
	}
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
