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

// A rollout never pulls a machine down that somebody upgraded further, and
// does not fight a change made on the machine.
func TestMachinesChangedByOtherMeansAreLeftAlone(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)
	seen := now.Add(-time.Second)
	long := now.Add(-time.Hour)
	ordered := func(m Machine) Machine {
		m.LastSeen, m.Dispatched, m.DispatchedAt, m.Claimed = &seen, true, long, true
		return m
	}
	for name, c := range map[string]struct {
		m      Machine
		target string
		want   MachineState
	}{
		"upgraded further by package":       {Machine{Version: "3.0.0", Previous: "1.0.0", LastSeen: &seen}, "2.0.0", MachineNewer},
		"further, after its order":          {ordered(Machine{Version: "3.0.0", Previous: "1.0.0", RanTarget: true}), "2.0.0", MachineNewer},
		"further while switched off":        {Machine{Version: "3.0.0", Previous: "1.0.0", LastSeen: &long}, "2.0.0", MachineNewer},
		"going back, on the release left":   {Machine{Version: "2.0.0", Previous: "2.0.0", LastSeen: &seen}, "1.0.0", MachineQueued},
		"going back, further than that":     {Machine{Version: "3.0.0", Previous: "2.0.0", LastSeen: &seen}, "1.0.0", MachineNewer},
		"ran it, runs the old one again":    {ordered(Machine{Version: "1.0.0", Previous: "1.0.0", RanTarget: true}), "2.0.0", MachineHeld},
		"ran it, old again, not ordered":    {Machine{Version: "1.0.0", Previous: "1.0.0", RanTarget: true, LastSeen: &seen}, "2.0.0", MachineHeld},
		"went back, upgraded again by hand": {Machine{Version: "2.0.0", Previous: "2.0.0", RanTarget: true, LastSeen: &seen}, "1.0.0", MachineHeld},
		"still fetching after the grace":    {ordered(Machine{Version: "1.0.0", Working: true}), "2.0.0", MachineUpgrading},
		"answered after a long download":    {ordered(Machine{Version: "1.0.0", HandedOverAt: seen}), "2.0.0", MachineUpgrading},
		"answered long ago, not back":       {ordered(Machine{Version: "1.0.0", HandedOverAt: long}), "2.0.0", MachineSilent},
	} {
		if got := Classify(c.m, c.target, cutoff); got.State != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got.State, got.Reason, c.want)
		}
	}
	// Such machines neither halt the rollout nor are ordered.
	p := Decide(RingCanary, []Standing{
		{Machine: Machine{ID: "a", Ring: RingCanary}, State: MachineUpgraded},
		{Machine: Machine{ID: "b", Ring: RingCanary}, State: MachineNewer},
	}, 4, true)
	if p.Wait != "" || p.Blocked != "" || len(p.Dispatch) != 0 || p.Apart != 1 || Advance(StateRunning, p.Outcome).NextRing != RingEarly {
		t.Fatalf("plan %+v", p)
	}
	// A later ring that is wholly ahead has nothing to do; canaries that are
	// ahead prove nothing.
	ahead := []Standing{{Machine: Machine{ID: "b", Ring: RingBroad}, State: MachineNewer}}
	if p := Decide(RingBroad, ahead, 4, true); p.Blocked != "" || Advance(StateRunning, p.Outcome).NextState != StateComplete {
		t.Fatalf("a ring that is ahead: %+v", p)
	}
	if p := Decide(RingCanary, []Standing{{Machine: Machine{ID: "c", Ring: RingCanary}, State: MachineNewer}}, 4, true); p.Blocked == "" {
		t.Fatal("canaries that are all ahead proved the build")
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
