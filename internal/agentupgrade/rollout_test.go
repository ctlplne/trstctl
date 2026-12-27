// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"testing"
	"time"
)

func TestMaintenanceWindows(t *testing.T) {
	night := []Window{{Days: []string{"sat"}, Start: "23:00", Minutes: 120}}
	for at, want := range map[string]bool{
		"2026-03-07T23:30:00Z": true,  // Saturday night
		"2026-03-08T00:30:00Z": true,  // runs past midnight
		"2026-03-08T01:00:00Z": false, // over
		"2026-03-07T22:59:00Z": false,
		"2026-03-08T23:30:00Z": false, // Sunday
	} {
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		if got := WindowOpen(night, now); got != want {
			t.Errorf("%s open = %v, want %v", at, got, want)
		}
	}
	if !WindowOpen(nil, time.Now()) {
		t.Error("no windows means always")
	}
	for _, bad := range [][]Window{{{Days: []string{"sat"}, Start: "25:00", Minutes: 60}}, {{Start: "01:00", Minutes: 60}}, {{Days: []string{"sat"}, Start: "01:00", Minutes: 5}}, {{Days: []string{"caturday"}, Start: "01:00", Minutes: 60}}} {
		if ValidatePacing(0, bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestMachinesAreCountedByWhatHappenedToThem(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)
	seen, gone := now.Add(-time.Second), now.Add(-time.Hour)
	long := now.Add(-20 * time.Minute)
	no := false
	for name, c := range map[string]struct {
		m    Machine
		want MachineState
	}{
		"off when its turn came":        {Machine{LastSeen: &gone}, MachineOff},
		"off before it fetched":         {Machine{LastSeen: &gone, Dispatched: true, DispatchedAt: long}, MachineOff},
		"took the update, then quiet":   {Machine{LastSeen: &gone, Dispatched: true, DispatchedAt: long, Claimed: true}, MachineSilent},
		"running, did not take it":      {Machine{LastSeen: &seen, Dispatched: true, DispatchedAt: long}, MachineHeld},
		"upgrades switched off":         {Machine{LastSeen: &seen, Ready: &no}, MachineHeld},
		"rolled back":                   {Machine{LastSeen: &seen, Guard: "rolled_back"}, MachineFailed},
		"back on the release, checked":  {Machine{Version: "2", Check: CheckPassed}, MachineUpgraded},
		"back on the release, unproven": {Machine{Version: "2"}, MachineUpgrading},
		"waiting its turn":              {Machine{LastSeen: &seen}, MachineQueued},
		"its guard still watching":      {Machine{Version: "2", Check: CheckPassed, Unproven: true}, MachineUpgrading},
		"off, already on the release":   {Machine{Version: "2", LastSeen: &gone, Check: CheckSilent}, MachineOff},
		"ordered again after a resume":  {Machine{Version: "2", LastSeen: &seen, Reorder: true}, MachineQueued},
	} {
		if got := Classify(c.m, "2", cutoff).State; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestBatchesKeepTheLimitAndSwitchedOffMachinesDoNotHalt(t *testing.T) {
	var all []Standing
	add := func(id string, ring Ring, state MachineState) {
		all = append(all, Standing{Machine: Machine{ID: id, Ring: ring}, State: state})
	}
	add("c", RingCanary, MachineUpgraded)
	add("late", RingCanary, MachineQueued) // came back
	for i := range 10 {
		add(string(rune('a'+i)), RingEarly, MachineQueued)
	}
	add("busy", RingEarly, MachineUpgrading)
	add("off", RingEarly, MachineOff)
	add("broad", RingBroad, MachineQueued)

	p := Decide(RingEarly, all, 4, true)
	if len(p.Dispatch) != 3 || p.Wait == "" {
		t.Fatalf("dispatch %v wait %q: want three beside the one changing", p.Dispatch, p.Wait)
	}
	if p := Decide(RingEarly, all, 4, false); len(p.Dispatch) != 0 {
		t.Fatalf("ordered %v outside the window", p.Dispatch)
	}

	done := []Standing{{Machine: Machine{ID: "x", Ring: RingCanary}, State: MachineUpgraded}, {Machine: Machine{ID: "y", Ring: RingCanary}, State: MachineOff}}
	p = Decide(RingCanary, done, 4, true)
	if d := Advance(StateRunning, p.Outcome); p.Wait != "" || d.NextRing != RingEarly {
		t.Fatalf("a switched-off machine held the ring back: %q %+v", p.Wait, d)
	}
	onlyOff := done[1:]
	if p := Decide(RingCanary, onlyOff, 4, true); p.Wait == "" {
		t.Fatal("a ring with every machine off must wait for one, not count as proven")
	}
	for _, bad := range []MachineState{MachineFailed, MachineSilent} {
		p := Decide(RingCanary, []Standing{{Machine: Machine{ID: "x", Ring: RingCanary}, State: bad}, {Machine: Machine{ID: "z", Ring: RingCanary}, State: MachineQueued}}, 4, true)
		if d := Advance(StateRunning, p.Outcome); d.NextState != StateHalted || len(p.Dispatch) != 0 {
			t.Fatalf("%s: %+v, dispatch %v", bad, d, p.Dispatch)
		}
	}
}
