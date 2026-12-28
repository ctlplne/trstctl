// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"maps"
	"slices"
	"strconv"
	"time"
)

// WorkKind names what the control plane has to do for a run.
type WorkKind string

const (
	WorkOffer   WorkKind = "offer"
	WorkStep    WorkKind = "step"
	WorkObserve WorkKind = "observe"
	// WorkRenew queues the renewal job of the key home. WorkRelease offers the
	// same job again, at the switch or after a retry.
	WorkRenew   WorkKind = "renew"
	WorkRelease WorkKind = "release"
	// WorkRevoke revokes the old certificate; WorkClose writes the record.
	WorkRevoke WorkKind = "revoke"
	WorkClose  WorkKind = "close"
	// WorkForget tells an agent of an ended run to drop its one-time key and any
	// pending key; DestinationID names the destination. WorkCleaned follows.
	WorkForget  WorkKind = "forget"
	WorkCleaned WorkKind = "cleaned"
)

// Work is one thing to do. The state says what is wanted, so a control plane
// that stopped anywhere finds all of it again.
type Work struct {
	Kind          WorkKind
	DestinationID string
	Phase         Phase
	Generation    int
}

// Key is the idempotency key of the work: the same work has the same key.
func (w Work) Key(runID string) string {
	return "rollout:" + runID + ":" + string(w.Kind) + ":" + string(w.Phase) + ":" + w.DestinationID + ":" + strconv.Itoa(w.Generation)
}

// Wanted lists the work that is due now. A paused or stopped run wants none.
func Wanted(p Plan, r Run, now time.Time) []Work {
	if r.Step.Over() {
		return forget(p, r)
	}
	if r.Status != StatusRunning {
		return nil
	}
	var out []Work
	for _, key := range slices.Sorted(maps.Keys(r.Jobs)) {
		j := r.Jobs[key]
		if j.State != JobWanted || now.Before(j.NotBefore) {
			continue
		}
		w := Work{Kind: WorkStep, DestinationID: j.DestinationID, Phase: j.Phase, Generation: j.Generation}
		switch {
		case j.Phase == phaseOffer:
			w.Kind = WorkOffer
		case j.Phase == phaseObserve:
			w.Kind = WorkObserve
		case j.Phase == phaseKey:
			w.Kind = WorkRenew
		case j.Phase == PhaseSwitch && j.DestinationID == p.KeyHome:
			w.Kind = WorkRelease
		}
		out = append(out, w)
	}
	if r.Compromise && !r.Revoked && (r.Step == StepOverlap || r.Step == StepRemove || r.Step == StepClose) {
		out = append(out, Work{Kind: WorkRevoke, Generation: 1})
	}
	if r.Step == StepClose {
		if p.RevokeOld && !r.Revoked && !r.Compromise {
			out = append(out, Work{Kind: WorkRevoke, Generation: 1})
		} else if !r.Compromise || r.Revoked {
			out = append(out, Work{Kind: WorkClose, Generation: 1})
		}
	}
	return out
}

// forget lists whom an ended run has to tell: everybody who was asked for a
// one-time key, and the key home once it was asked for a key.
func forget(p Plan, r Run) []Work {
	if r.Cleaned {
		return nil
	}
	var out []Work
	for _, d := range p.Destinations() {
		asked := r.Jobs[JobKey(d.TargetID, phaseOffer)] != nil || (d.TargetID == p.KeyHome && r.Jobs[JobKey(d.TargetID, phaseKey)] != nil)
		if asked {
			out = append(out, Work{Kind: WorkForget, DestinationID: d.TargetID, Generation: 1})
		}
	}
	return append(out, Work{Kind: WorkCleaned})
}

// reminderDays are the days before the end of the old certificate at which the
// owners of a stopped run hear about it again.
var reminderDays = []int{30, 14, 7, 3, 1}

// waiting lists the jobs of a running run that wait for a unit, such as one that
// cannot be asked now.
func waiting(r Run) []string {
	if r.Status != StatusRunning || r.Step.Over() {
		return nil
	}
	var out []string
	for _, key := range slices.Sorted(maps.Keys(r.Jobs)) {
		if j := r.Jobs[key]; !j.WaitingSince.IsZero() && j.State != JobDone {
			out = append(out, key)
		}
	}
	return out
}

// ReminderDue returns the reminder that is due for a run that stopped or that
// waits, or 0. A run that waits for weeks would otherwise let the old
// certificate end without a word.
func ReminderDue(r Run, now time.Time) int {
	stopped := r.Status == StatusStopped
	told := r.StoppedAt // when people heard of it first
	if !stopped {
		wait := waiting(r)
		if len(wait) == 0 {
			return 0
		}
		told = r.Jobs[wait[0]].WaitingSince
		for _, key := range wait[1:] {
			if since := r.Jobs[key].WaitingSince; since.Before(told) {
				told = since
			}
		}
		told = told.Add(WaitingNoticeAfter)
	}
	if r.Old == nil || r.Old.NotAfter.IsZero() || !stopped && now.Before(told) {
		return 0
	}
	left := r.Old.NotAfter.Sub(now)
	due := 0
	for _, days := range reminderDays {
		limit := time.Duration(days) * 24 * time.Hour
		// A limit that had passed when people heard of it was in the first notice.
		if left <= limit && r.Old.NotAfter.Sub(told) > limit {
			due = days
		}
	}
	if due == 0 || (r.Reminded != 0 && due >= r.Reminded) {
		return 0
	}
	return due
}
