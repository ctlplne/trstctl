// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// A high-availability pair that is managed directly: both members are units,
// and each is asked itself what its active configuration holds. With
// configuration synchronization on, the change is made on the active (or
// active-primary) member only, as the vendor advises, and the other keeps the
// step open until it has it. With synchronization off, each member gets the
// change itself. Which member is active is read at every call, so a failover
// changes where the next call writes and nothing else.

// haState is what a firewall says about its pair.
type haState struct {
	enabled             bool
	mode, state         string
	peerSerial          string
	syncEnabled, synced bool
}

func (h haState) active() bool { return h.state == "active" || h.state == "active-primary" }

func (c *Connector) haState(ctx context.Context, sb connector.Sandbox) (haState, error) {
	result, err := c.op(ctx, sb, "<show><high-availability><state></state></high-availability></show>")
	if err != nil {
		return haState{}, err
	}
	group := result.child("group")
	return haState{enabled: result.value("enabled") == "yes", mode: group.value("mode"), state: group.value("local-info", "state"),
		peerSerial: group.value("peer-info", "serial-num"), syncEnabled: group.value("running-sync-enabled") == "yes",
		synced: group.value("running-sync") == "synchronized"}, nil
}

// refusePairWithoutPeer stops a destination that names one member of a pair
// only: the other would never be confirmed.
func (r *phaseRun) refusePairWithoutPeer(ctx context.Context) error {
	state, err := r.d.c.haState(ctx, r.sb)
	if err != nil {
		return err
	}
	if state.enabled {
		return refused("This firewall is one half of a high-availability pair, and the destination names only it.",
			"Name the other member's management address as peer_endpoint, so that both are changed and confirmed.")
	}
	return nil
}

// side is one member as one call found it.
type side struct {
	member
	ha        haState
	reachable bool
}

// on is this run as it works on one member.
func (r *phaseRun) on(s side) *phaseRun {
	at := *r
	d := *r.d
	d.c = s.c
	at.d, at.info = &d, s.info()
	at.proof = maps.Clone(r.proof)
	at.active, at.adds, at.removes = nil, nil, nil
	return &at
}

// activeFingerprints reads the certificates of the rule in the active
// configuration.
func (r *phaseRun) activeFingerprints(ctx context.Context) ([]string, error) {
	entry, err := r.d.c.configEntry(ctx, r.sb, "show", r.ruleAt)
	if err != nil {
		return nil, err
	}
	view, err := viewRule(entry)
	if err != nil {
		return nil, err
	}
	running, err := r.d.c.certificateObjects(ctx, r.sb, "show", r.holders, func(name string) bool {
		return slices.Contains(view.certificates, name)
	})
	if err != nil {
		return nil, err
	}
	return fingerprintsOf(running, view.certificates), nil
}

// sides looks at both members.
func (r *phaseRun) sides(ctx context.Context) []side {
	var out []side
	for _, c := range []*Connector{r.d.c, r.d.Peer} {
		s := side{member: member{c: c}}
		info, err := c.systemInfo(ctx, r.sb)
		if err == nil {
			s.ha, err = c.haState(ctx, r.sb)
		}
		if err == nil {
			s.reachable = true
			s.serial, s.name, s.version, s.connected = info.serial, info.hostname, info.version, true
		}
		out = append(out, s)
	}
	return out
}

func (r *phaseRun) runPair(ctx context.Context) (orderedrollout.Answer, error) {
	if r.d.Peer == nil {
		return orderedrollout.Answer{}, errors.New("paloalto: the destination has no connection to peer_endpoint")
	}
	both := r.sides(ctx)
	// A member that does not answer is known from the approval.
	var unknown []string
	for _, id := range r.request.Units {
		if !slices.ContainsFunc(both, func(s side) bool { return s.serial == id }) {
			unknown = append(unknown, id)
		}
	}
	var members []side
	for _, s := range both {
		if !s.reachable {
			if len(unknown) == 0 {
				continue
			}
			s.serial, unknown = unknown[0], unknown[1:]
		}
		if len(r.request.Units) == 0 || slices.Contains(r.request.Units, s.serial) {
			members = append(members, s)
		}
	}
	if len(members) == 0 {
		return r.answerAll(cmpIDs(r.request.Units, r.settings.Rule),
			waiting("Neither member of the pair answers as one that the approval names.", "Check the two management addresses.")), nil
	}

	var active, any *side
	sync, old, reachable := true, 0, 0
	r.oldest = ""
	for i := range members {
		s := &members[i]
		if !s.reachable {
			continue
		}
		reachable++
		any = s
		sync = sync && s.ha.syncEnabled
		if s.ha.active() && active == nil {
			active = s
		}
		if !s.info().holdsSeveral() {
			old, r.oldest = old+1, s.version
		}
	}
	r.single = old > 0

	units := make([]orderedrollout.Unit, len(members))
	for i, s := range members {
		units[i] = orderedrollout.Unit{ID: s.serial, Name: s.name, Kind: "firewall", Version: s.version,
			State: orderedrollout.UnitDone, Proof: map[string]string{"rule": r.settings.Rule}}
		if s.reachable {
			units[i].Proof["ha_state"] = s.ha.state
		}
	}
	answer := orderedrollout.Answer{}
	set := func(i int, err error) {
		if wait := applyOutcome(&units[i], err); wait > 0 && (answer.Again == 0 || wait < answer.Again) {
			answer.Again = wait
		}
	}
	all := func(err error) {
		for i := range units {
			set(i, err)
		}
	}
	away := waiting("This member of the pair does not answer. The step stays open until it does.",
		"Check that it is on and that the relay reaches its management address.")

	problem := r.pairProblem(members, both)
	switch {
	case problem != nil:
		all(problem)
	case any == nil:
		all(away)
	case r.request.Phase == orderedrollout.PhaseCheck:
		for i, s := range members {
			switch {
			case !s.reachable:
				set(i, away)
			case reachable < len(members) && len(r.request.Units) == 0:
				set(i, away)
			default:
				run := r.on(s)
				err := run.check(ctx)
				units[i].Active = run.active
				if err == nil && s.ha.syncEnabled && !s.ha.synced {
					err = waiting("This member is not synchronized with its peer.", "Let the pair finish synchronizing, or find out why it does not.")
				}
				set(i, err)
			}
		}
	case r.request.Phase == orderedrollout.PhaseObserve:
		var list []member
		for _, s := range members {
			list = append(list, s.member)
		}
		r.on(*any).observeFleet(ctx, list, units, &answer, all)
	case sync:
		r.changeSynchronized(ctx, members, active, units, set, away)
	default:
		// Each member on its own, the active one last.
		order := make([]int, len(members))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int {
			switch {
			case members[a].ha.active() == members[b].ha.active():
				return 0
			case members[a].ha.active():
				return 1
			}
			return -1
		})
		for _, i := range order {
			if !members[i].reachable {
				set(i, away)
				continue
			}
			run := r.on(members[i])
			err := run.phase(ctx)
			units[i].Active = run.active
			for k, v := range run.proof {
				units[i].Proof[k] = v
			}
			set(i, err)
		}
	}
	for i := range units {
		units[i].At = time.Now().UTC()
	}
	if len(r.request.Only) > 0 {
		units = slices.DeleteFunc(units, func(u orderedrollout.Unit) bool { return !slices.Contains(r.request.Only, u.ID) })
	}
	answer.Units = units
	return answer, nil
}

// pairProblem refuses two firewalls that are not each other's peer.
func (r *phaseRun) pairProblem(members, both []side) error {
	var serials []string
	for _, s := range both {
		if s.reachable {
			serials = append(serials, s.serial)
		}
	}
	for _, s := range members {
		if !s.reachable {
			continue
		}
		if !s.ha.enabled {
			return refused("The firewall "+cmpOr(s.name, s.serial)+" is not in a high-availability pair.",
				"Remove peer_endpoint, or name the two members of one pair.")
		}
		if s.ha.peerSerial != "" && len(serials) == 2 && !slices.Contains(serials, s.ha.peerSerial) || s.ha.peerSerial == s.serial {
			return refused("endpoint and peer_endpoint are not each other's peer.", "Name the two members of one pair.")
		}
	}
	if len(serials) == 2 && serials[0] == serials[1] {
		return refused("endpoint and peer_endpoint are the same firewall.", "Name the other member's own management address.")
	}
	return nil
}

// changeSynchronized makes the change on the active member and asks each member
// whether its active configuration has it.
func (r *phaseRun) changeSynchronized(ctx context.Context, members []side, active *side, units []orderedrollout.Unit, set func(int, error), away error) {
	if active == nil {
		for i, s := range members {
			if !s.reachable {
				set(i, away)
				continue
			}
			set(i, waiting("Neither member that answers is active, and changes are made on the active one.", "trstctl goes on when a member is active."))
		}
		return
	}
	run := r.on(*active)
	err := run.phase(ctx)
	for k, v := range run.proof {
		r.proof[k] = v
	}
	for i, s := range members {
		for k, v := range run.proof {
			units[i].Proof[k] = v
		}
		switch {
		case !s.reachable:
			set(i, away)
		case err != nil && s.serial == active.serial:
			units[i].Active = run.active
			set(i, err)
		case err != nil:
			set(i, waiting("The change is not yet on the active member "+cmpOr(active.name, active.serial)+".", "See that member."))
		default:
			other := r.on(s)
			held, readErr := other.activeFingerprints(ctx)
			if readErr != nil {
				set(i, readErr)
				continue
			}
			units[i].Active = held
			if r.wanted(holdsFingerprints(held)) {
				continue
			}
			why := "Configuration synchronization has not brought the change to this member yet."
			if s.serial == active.serial {
				why = "The active member does not hold the change."
			}
			set(i, waiting(why, "Look at the pair's synchronization state if this stays."))
		}
	}
}

// holdsFingerprints is a rule's certificates as wanted reads them.
func holdsFingerprints(fingerprints []string) firewallState {
	state := firewallState{certificates: fingerprints, fingerprints: map[string]string{}}
	for _, f := range fingerprints {
		state.fingerprints[f] = strings.ToLower(f)
	}
	return state
}
