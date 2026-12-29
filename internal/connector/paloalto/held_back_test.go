// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orderedrollout"
)

// A Panorama before 10.2 pushes everything that is committed. What another
// administrator committed and holds back must not reach a firewall by
// trstctl's push, in any step, whenever they committed it.
func TestAnOldPanoramaNeverPushesWhatSomebodyElseHoldsBack(t *testing.T) {
	const theirs = "/config/shared/address/entry[@name='alex-held-back']"
	old := estateOptions{panorama: "10.1.9", versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}}
	alex := func(e *estate) {
		t.Helper()
		if err := e.panorama.Change("alex", "set", theirs, "<ip-netmask>192.0.2.9</ip-netmask>"); err != nil {
			t.Fatal(err)
		}
		if err := e.panorama.Commit("alex"); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
		for _, when := range []string{"before trstctl's commit", "after trstctl's commit"} {
			t.Run(string(phase)+", "+when, func(t *testing.T) {
				e := newEstate(t, old)
				e.panorama.AddAdministrator("alex", []byte("other-key"))
				r := e.next()
				request := func(phase orderedrollout.Phase) orderedrollout.Request {
					out := r.request(phase)
					out.WindowOpen = true
					return out
				}
				e.expect(request(orderedrollout.PhaseCheck), e.both(orderedrollout.UnitDone))
				if phase != orderedrollout.PhaseAdd {
					e.expect(request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
				}
				if phase == orderedrollout.PhaseRemove {
					e.switchServer(r)
				}
				if when == "after trstctl's commit" {
					// trstctl commits, and one firewall is away for the push.
					e.panorama.SetConnected(secondFW, false)
					e.askAll(request(phase))
					alex(e)
					e.panorama.SetConnected(secondFW, true)
				} else {
					alex(e)
				}
				pushes := len(e.panorama.PushedSerials())
				units := e.askAll(request(phase))
				for serial, fw := range e.firewalls {
					if strings.Contains(fw.Active("/config/panorama"), "192.0.2.9") {
						t.Fatalf("%s: what alex holds back is active on %s", phase, serial)
					}
				}
				unit := units[secondFW]
				if unit.State != orderedrollout.UnitRefused || !strings.Contains(unit.Why, "behind Panorama") || !strings.Contains(unit.Why, "alex") {
					t.Fatalf("%+v", unit)
				}
				if when == "before trstctl's commit" && (len(e.panorama.PushedSerials()) != pushes ||
					e.panorama.Candidate(e.ruleOnPanorama()) != e.panorama.Active(e.ruleOnPanorama())) {
					t.Fatal("something was changed or pushed")
				}
				// Their change goes out when they push it; then trstctl goes on.
				if err := e.panorama.Push(); err != nil {
					t.Fatal(err)
				}
				e.expect(request(phase), e.both(orderedrollout.UnitDone))
			})
		}
	}
}

// trstctl's own unfinished step is not somebody else's change.
func TestAnOldPanoramaRepeatsItsOwnPushForAFirewallThatWasAway(t *testing.T) {
	e := newEstate(t, estateOptions{panorama: "10.1.9", versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}})
	r := e.next()
	add := r.request(orderedrollout.PhaseAdd)
	add.WindowOpen = true
	e.panorama.SetConnected(secondFW, false)
	e.askAll(add)
	e.panorama.SetConnected(secondFW, true)
	e.expect(add, e.both(orderedrollout.UnitDone))
}

// A push can carry the templates alone. It says nothing about the policy that
// somebody committed before it and holds back.
func TestAnOldPanoramaNeverPushesPolicyHeldBackBehindAPushOfTemplates(t *testing.T) {
	const theirs = "/config/shared/address/entry[@name='alex-held-back']"
	old := estateOptions{panorama: "10.1.9", versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}}
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
		t.Run(string(phase), func(t *testing.T) {
			e := newEstate(t, old)
			e.panorama.AddAdministrator("alex", []byte("other-key"))
			r := e.next()
			request := func(phase orderedrollout.Phase) orderedrollout.Request {
				out := r.request(phase)
				out.WindowOpen = true
				return out
			}
			e.expect(request(orderedrollout.PhaseCheck), e.both(orderedrollout.UnitDone))
			if phase != orderedrollout.PhaseAdd {
				e.expect(request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
			}
			if phase == orderedrollout.PhaseRemove {
				e.switchServer(r)
			}
			if err := e.panorama.Change("alex", "set", theirs, "<ip-netmask>192.0.2.9</ip-netmask>"); err != nil {
				t.Fatal(err)
			}
			if err := e.panorama.Commit("alex"); err != nil {
				t.Fatal(err)
			}
			if err := e.panorama.PushTemplates(); err != nil {
				t.Fatal(err)
			}
			pushes := len(e.panorama.PushedSerials())
			units := e.askAll(request(phase))
			for serial, fw := range e.firewalls {
				if strings.Contains(fw.Active("/config/panorama"), "192.0.2.9") {
					t.Fatalf("%s: what alex holds back is active on %s", phase, serial)
				}
				if unit := units[serial]; unit.State != orderedrollout.UnitRefused || !strings.Contains(unit.Why, "behind Panorama") {
					t.Fatalf("%+v", unit)
				}
			}
			if len(e.panorama.PushedSerials()) != pushes || e.panorama.Candidate(e.ruleOnPanorama()) != e.panorama.Active(e.ruleOnPanorama()) {
				t.Fatal("something was changed or pushed")
			}
			if err := e.panorama.PushPolicy(); err != nil {
				t.Fatal(err)
			}
			e.expect(request(phase), e.both(orderedrollout.UnitDone))
		})
	}
}

// What trstctl committed and could not push, because the run was interrupted,
// leaves the firewalls out of sync by its own doing: the next attempt goes on.
func TestAnOldPanoramaGoesOnWithItsOwnCommittedStep(t *testing.T) {
	e := newEstate(t, estateOptions{panorama: "10.1.9", versions: map[string]string{firstFW: "10.1.9", secondFW: "10.1.9"}})
	r := e.next()
	add := r.request(orderedrollout.PhaseAdd)
	add.WindowOpen = true
	e.panorama.SetConnected(firstFW, false)
	e.panorama.SetConnected(secondFW, false)
	pushes := len(e.panorama.PushedSerials())
	e.askAll(add)
	if len(e.panorama.PushedSerials()) != pushes || e.panorama.Candidate(e.ruleOnPanorama()) != e.panorama.Active(e.ruleOnPanorama()) {
		t.Fatal("the step was not left committed and not pushed")
	}
	e.panorama.SetConnected(firstFW, true)
	e.panorama.SetConnected(secondFW, true)
	e.expect(add, e.both(orderedrollout.UnitDone))
}
