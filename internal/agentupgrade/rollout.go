// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Bounds of a rollout's pacing.
const (
	// DefaultBatchSize is how many machines change at once when a campaign
	// does not say.
	DefaultBatchSize = 50
	MaxBatchSize     = 1000
	maxWindows       = 14
)

// Window is a maintenance window in UTC: on the named days, from Start, for
// Minutes. A window may run past midnight.
type Window struct {
	Days    []string `json:"days"`
	Start   string   `json:"start"`
	Minutes int      `json:"minutes"`
}

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday,
	"wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// ValidatePacing refuses a batch size or windows that the sweep could not keep.
func ValidatePacing(batch int, windows []Window) error {
	if batch < 0 || batch > MaxBatchSize {
		return fmt.Errorf("agentupgrade: batch_size must be between 1 and %d, or 0 for the default of %d", MaxBatchSize, DefaultBatchSize)
	}
	if len(windows) > maxWindows {
		return fmt.Errorf("agentupgrade: at most %d maintenance windows", maxWindows)
	}
	for _, w := range windows {
		if _, err := time.Parse("15:04", w.Start); err != nil {
			return errors.New("agentupgrade: a maintenance window starts at HH:MM in UTC")
		}
		if w.Minutes < 15 || w.Minutes > 24*60 {
			return errors.New("agentupgrade: a maintenance window lasts from 15 to 1440 minutes")
		}
		if len(w.Days) == 0 {
			return errors.New("agentupgrade: a maintenance window names its days (mon to sun)")
		}
		for _, d := range w.Days {
			if _, ok := weekdays[strings.ToLower(d)]; !ok {
				return fmt.Errorf("agentupgrade: unknown day %q in a maintenance window; use mon to sun", d)
			}
		}
	}
	return nil
}

// WindowOpen says whether work may start now. No windows means always.
func WindowOpen(windows []Window, now time.Time) bool {
	if len(windows) == 0 {
		return true
	}
	now = now.UTC()
	for _, w := range windows {
		at, err := time.Parse("15:04", w.Start)
		if err != nil {
			continue
		}
		for _, back := range []int{0, 1} {
			day := now.AddDate(0, 0, -back)
			start := time.Date(day.Year(), day.Month(), day.Day(), at.Hour(), at.Minute(), 0, 0, time.UTC)
			if now.Before(start) || !now.Before(start.Add(time.Duration(w.Minutes)*time.Minute)) {
				continue
			}
			if slices.ContainsFunc(w.Days, func(d string) bool { return weekdays[strings.ToLower(d)] == start.Weekday() }) {
				return true
			}
		}
	}
	return false
}

// MachineState is where one machine stands in a rollout.
type MachineState string

// The states, in the words the console and the CLI show.
const (
	MachineUpgraded  MachineState = "upgraded"
	MachineQueued    MachineState = "queued"
	MachineUpgrading MachineState = "upgrading"
	// MachineOff was not reachable when its turn came. It is counted apart and
	// upgrades when it returns.
	MachineOff MachineState = "off"
	// MachineHeld is running and was not changed: it cannot or did not take
	// the order.
	MachineHeld MachineState = "held"
	// MachineFailed tried and did not work; MachineSilent took the update and
	// went quiet. Both halt a rollout.
	MachineFailed MachineState = "failed"
	MachineSilent MachineState = "silent"
	// MachineNewer runs a release ahead of the rollout and is left alone.
	MachineNewer MachineState = "newer"
)

// MachineStates lists every state, what needs a look first.
var MachineStates = []MachineState{MachineFailed, MachineSilent, MachineHeld, MachineOff,
	MachineNewer, MachineUpgrading, MachineQueued, MachineUpgraded}

// Report is an agent's own account of its upgrades, on its heartbeat.
type Report struct {
	// Ready is true when the owner allowed upgrades and the guard is set up.
	Ready bool `json:"ready"`
	// Reason says why not, in words for the machine's owner.
	Reason string `json:"reason,omitempty"`
	// Last is what the upgrade guard last did here.
	Last *Outcome `json:"last,omitempty"`
}

// Outcome is the guard's result for one campaign's order.
type Outcome struct {
	Status     string `json:"status"`
	CampaignID string `json:"campaign_id"`
	Round      int    `json:"round"`
	Version    string `json:"version"`
	Reason     string `json:"reason,omitempty"`
}

// VerifyGrace is how long a machine that was ordered, or that runs the new
// release and owes a self-check, may stay quiet before that counts against it.
// A machine not heard from for this long counts as switched off.
const VerifyGrace = 10 * time.Minute

// CheckState is where the functional self-check of an upgraded machine stands.
type CheckState int

// Self-check states.
const (
	CheckPending CheckState = iota
	CheckPassed
	CheckFailed
	CheckSilent
)

// Machine is what the control plane knows about one machine of a campaign.
type Machine struct {
	ID, Name string
	Ring     Ring
	Version  string
	LastSeen *time.Time
	// Dispatched is set when the current round sent this machine an order.
	Dispatched   bool
	DispatchedAt time.Time
	// Claimed: the machine fetched the order.
	Claimed bool
	// Working: the machine holds the order's job claim and keeps it alive,
	// which it does while it fetches the build.
	Working bool
	// WindowClosed: the rollout's maintenance windows are closed now, or opened
	// too recently for a machine to have taken its order again.
	WindowClosed bool
	// HandedOverAt is when the machine answered the order: from then on its
	// upgrade guard installs the build.
	HandedOverAt time.Time
	// RanTarget: the new release has run healthily on this machine.
	RanTarget bool
	// Previous is the release that the rollout takes the fleet away from.
	Previous string
	// ReportedFailed: the machine's signed receipt says the order failed.
	ReportedFailed bool
	// Guard is what the machine's upgrade guard did for this campaign and
	// round: empty, "upgraded", "rolled_back" or "refused".
	Guard, GuardReason string
	// Ready is the machine's own word on whether it can be upgraded; nil from
	// an agent too old to say.
	Ready    *bool
	NotReady string
	// Unproven: the machine's upgrade guard has not yet settled that the new
	// build is healthy. The ring does not move on before it has.
	Unproven bool
	// Reorder: the machine runs the target release, was ordered before the
	// latest resume and never passed its self-check, so it is ordered again.
	Reorder bool
	// Check is the self-check of a machine already on the target release.
	Check CheckState
}

// Standing is a machine's state and, when something holds it back, why.
type Standing struct {
	Machine
	State  MachineState
	Reason string
}

// Classify places one machine. quietSince is the newest moment a machine may
// last have been heard from and still count as running.
func Classify(m Machine, target string, quietSince time.Time) Standing {
	s := Standing{Machine: m}
	if m.Version != target {
		m.Check, s.Check = CheckPending, CheckPending
	}
	quiet := m.LastSeen != nil && m.LastSeen.Before(quietSince)
	old := m.Dispatched && m.orderedSince().Before(quietSince)
	switch {
	case m.Reorder:
		s.State = MachineQueued
	case m.Version == target && !m.Dispatched && quiet && m.Check != CheckPassed && m.Check != CheckFailed:
		// Already on the release, and switched off: nothing to hold against it.
		s.State, s.Reason = MachineOff, "switched off or unreachable"
	case m.Version == target:
		switch m.Check {
		case CheckPassed:
			s.State = MachineUpgraded
			if m.Unproven {
				s.State = MachineUpgrading
			}
		case CheckFailed:
			s.State, s.Reason = MachineFailed, "runs the new release and failed its self-check"
		case CheckSilent:
			s.State, s.Reason = MachineSilent, "runs the new release and never answered its self-check"
		default:
			s.State = MachineUpgrading
		}
	case NewerThanRollout(m.Version, target, m.Previous):
		s.State, s.Reason = MachineNewer, "runs a newer release"
	case m.RanTarget:
		s.State, s.Reason = MachineHeld, "ran "+target+" and runs "+m.Version+
			" again: it was changed on the machine and is not ordered again"
	case m.Guard == "rolled_back":
		s.State, s.Reason = MachineFailed, "went back to its previous release by itself: "+m.GuardReason
	case m.Guard == "refused":
		s.State, s.Reason = MachineFailed, "its upgrade guard refused the build: "+m.GuardReason
	case m.ReportedFailed:
		s.State, s.Reason = MachineFailed, "reported that the upgrade failed"
	case m.Dispatched && m.Claimed:
		switch {
		case m.awaitsWindow() && !m.Working && quiet:
			s.State, s.Reason = MachineOff, "switched off before it installed; upgrades when it returns"
		case m.awaitsWindow():
			s.State, s.Reason = MachineUpgrading, "has taken the order and installs it in the next maintenance window"
		case old && !m.Working:
			s.State, s.Reason = MachineSilent, "took the update and has not come back on the new release"
		default:
			s.State = MachineUpgrading
		}
	case m.Dispatched:
		switch {
		case !old:
			s.State = MachineUpgrading
		case quiet:
			s.State, s.Reason = MachineOff, "switched off or unreachable; upgrades when it returns"
		default:
			s.State, s.Reason = MachineHeld, "is running and has not taken the order; check that upgrades are allowed on it"
		}
	case m.Ready != nil && !*m.Ready:
		s.State, s.Reason = MachineHeld, m.NotReady
	case quiet:
		s.State, s.Reason = MachineOff, "switched off or unreachable; upgrades when it returns"
	default:
		s.State = MachineQueued
	}
	return s
}

// awaitsWindow says that a machine has fetched an order which it may not
// install now. It has changed nothing yet, so a claim that lapsed, as one does
// over a restart, is not held against it: it takes the order again in the next
// window.
func (m Machine) awaitsWindow() bool {
	return m.Dispatched && m.Claimed && m.WindowClosed && m.HandedOverAt.IsZero()
}

// orderedSince is when the wait for the new release began: at the order, or
// later when the machine answered it after a long download.
func (m Machine) orderedSince() time.Time {
	if m.HandedOverAt.After(m.DispatchedAt) {
		return m.HandedOverAt
	}
	return m.DispatchedAt
}

// Plan is what one sweep step does with a rollout.
type Plan struct {
	// Outcome is the current ring's, with the failures and silences of every
	// ring up to it. It is scored only when Wait is empty.
	Outcome RingOutcome
	// Wait says why the ring is not yet decided.
	Wait string
	// Dispatch are the machines to order now.
	Dispatch []string
	// Blocked says why the ring can never be decided as it is: every machine
	// in it runs and none can upgrade.
	Blocked string
	// Apart counts the machines of the rings so far that are not on the
	// target release and do not hold the rollout: switched off or held back.
	Apart int
}

// Decide plans one step for the ring the campaign is in. Machines of earlier
// rings that have come back are ordered beside it; no more than batch machines
// change at once, and no order leaves outside the maintenance windows.
func Decide(ring Ring, standings []Standing, batch int, windowOpen bool) Plan {
	if batch <= 0 {
		batch = DefaultBatchSize
	}
	current := slices.Index(Rings, ring)
	p := Plan{Outcome: RingOutcome{Ring: ring}}
	var queued []string
	var upgrading, waiting, ringOpen, ringOff, ringUpgraded, ringNewer, ringSize int
	for _, s := range standings {
		at := slices.Index(Rings, s.Ring)
		if at < 0 || at > current {
			continue
		}
		mine := at == current
		if mine {
			ringSize++
		}
		switch s.State {
		case MachineQueued:
			queued = append(queued, s.ID)
			if mine {
				ringOpen++
			}
		case MachineUpgrading:
			upgrading++
			if s.awaitsWindow() {
				waiting++
			}
			if mine {
				ringOpen++
			}
		case MachineUpgraded:
			if mine {
				ringUpgraded++
				p.Outcome.Verified++
				p.Outcome.Dispatched++
			}
		case MachineFailed:
			// Running the new release and not working is told apart, so that
			// the halt names what to look at.
			if s.Check == CheckFailed {
				p.Outcome.CheckFailed++
			} else {
				p.Outcome.Failed++
			}
			p.Outcome.Dispatched++
		case MachineSilent:
			p.Outcome.Dispatched++
		case MachineOff:
			p.Apart++
			if mine {
				ringOff++
			}
		case MachineHeld:
			p.Apart++
		case MachineNewer:
			p.Apart++
			if mine {
				ringNewer++
			}
		}
	}
	if p.Outcome.Failed > 0 || p.Outcome.CheckFailed > 0 || p.Outcome.Silent() > 0 {
		return p
	}
	if windowOpen {
		if room := batch - upgrading; room > 0 {
			p.Dispatch = queued[:min(room, len(queued))]
		}
	}
	switch {
	case ringSize == 0:
		p.Blocked = "Halted: the " + string(ring) + " ring has no agents assigned. An empty ring proves nothing, " +
			"and advancing through it would skip the stage whose failure is supposed to stop this rollout."
	case ringOpen > 0 && !windowOpen && upgrading == waiting:
		p.Wait = "Waiting for the next maintenance window."
	case ringOpen > 0:
		p.Wait = fmt.Sprintf("%d machines of the %s ring are still to finish.", ringOpen, ring)
	case ringUpgraded == 0 && ringOff > 0:
		p.Wait = fmt.Sprintf("Every machine left in the %s ring is switched off; waiting for one to return.", ring)
	case ringUpgraded == 0 && current > 0 && ringNewer == ringSize:
		// The canaries proved the build, and these need nothing from it.
	case ringUpgraded == 0:
		p.Blocked = fmt.Sprintf("Halted: no machine in the %s ring can upgrade. See what holds each one back.", ring)
	}
	return p
}
