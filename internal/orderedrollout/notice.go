// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// What people are told about a run. The page of a run, the command line and the
// notices say the same words, so they are made in one place.

// WaitingNoticeAfter is how long a destination is waited for before people hear of
// it: long enough for a device that restarts to come back by itself.
const WaitingNoticeAfter = time.Hour

// NoticeKind says what a notice is about.
type NoticeKind string

const (
	NoticeStopped   NoticeKind = "stopped"
	NoticeWaiting   NoticeKind = "waiting"
	NoticeFinished  NoticeKind = "finished"
	NoticeTakenBack NoticeKind = "taken_back"
)

// Wait is a destination that holds a running run up.
type Wait struct {
	// DestinationID is empty for the fresh connection.
	DestinationID, Name string
	Phase               Phase
	Since               time.Time
	// Heard is when people hear of it first.
	Heard time.Time
	Why   string
	// LookAt says what a person can look at.
	LookAt string
}

// HeardAt is when people hear of a wait that began at since: after an hour, and
// sooner when the old certificate comes near its end.
func HeardAt(r Run, since time.Time) time.Time {
	after := WaitingNoticeAfter
	if r.Old != nil && !r.Old.NotAfter.IsZero() {
		after = min(after, max(r.Old.NotAfter.Sub(since)/10, time.Minute))
	}
	return since.Add(after)
}

// Phase is what a step asks of the destinations.
func (s Step) Phase() Phase {
	switch s {
	case StepAdd:
		return PhaseAdd
	case StepSwitch:
		return PhaseSwitch
	case StepObserve:
		return PhaseObserve
	case StepRemove:
		return PhaseRemove
	case StepUndo:
		return PhaseUndo
	}
	return PhaseCheck
}

// Waits lists the destinations whose units could not be asked or changed yet,
// as their agents said.
func (r Run) Waits(p Plan) []Wait {
	if r.Status != StatusRunning || r.Step.Over() {
		return nil
	}
	var out []Wait
	wait := func(id, name string, j *Job) {
		if j == nil || j.State == JobDone || j.State == JobStopped || j.Why == "" {
			return
		}
		w := Wait{DestinationID: id, Name: name, Phase: j.Phase, Since: r.StepSince, Why: j.Why,
			LookAt: "the units of the run say what each of them needs"}
		if !j.WaitingSince.IsZero() {
			w.Since = j.WaitingSince
		}
		if j.Attempts > 0 {
			w.LookAt = "the run tries again by itself and stops after the third try; the log of the agent says more"
		} else if i := slices.IndexFunc(j.Units, func(u Unit) bool { return u.State != UnitDone && u.Next != "" }); i >= 0 {
			w.LookAt = j.Units[i].Next
		}
		w.Heard = HeardAt(r, w.Since)
		out = append(out, w)
	}
	for _, d := range p.Destinations() {
		wait(d.TargetID, cmp.Or(d.TargetName, d.TargetID), r.job(d.TargetID, r.Step.Phase()))
	}
	if r.Step == StepObserve {
		wait("", "the fresh connection", r.job("", phaseObserve))
	}
	return out
}

// Notice is one thing to tell the owners.
type Notice struct {
	Kind NoticeKind
	// Key is the same for the same news, so that it is told once.
	Key string
	// Stuck are the destinations that hold the run up.
	Stuck    []string
	Headline string
	Detail   string
	// Failing says that connections may fail now.
	Failing bool
	// Reminder is the reminder that this notice is, in days before the end of the
	// old certificate, or 0.
	Reminder int
}

// destinationNames names the destinations with these IDs, in the order of the plan.
func destinationNames(p Plan, ids []string) string {
	var names []string
	for _, d := range p.Destinations() {
		if slices.Contains(ids, d.TargetID) {
			names = append(names, cmp.Or(d.TargetName, d.TargetID))
		}
	}
	return strings.Join(names, ", ")
}

// Traffic says whether connections keep working as the run stands, and if not
// or if nobody can know, where.
func Traffic(p Plan, r Run, now time.Time) (string, bool) {
	var unconfirmed []string
	for _, j := range r.Jobs {
		if j.State != JobStopped {
			continue
		}
		if _, mode, ok := p.Destination(j.DestinationID); ok && mode == ModeServe && (j.Phase == PhaseSwitch || j.Phase == PhaseUndo) {
			unconfirmed = append(unconfirmed, j.DestinationID)
		}
	}
	var kept []string
	for _, l := range r.LeftOut {
		kept = append(kept, l.DestinationID)
	}
	switch {
	case r.Old != nil && !r.Old.NotAfter.IsZero() && !now.Before(r.Old.NotAfter) && r.Step != StepDone && (r.Step != StepOverlap && r.Step != StepRemove && r.Step != StepClose):
		return "The old certificate has ended: clients that check it fail wherever it is still served.", true
	case len(unconfirmed) > 0:
		return "Check " + destinationNames(p, unconfirmed) + " now: trstctl could not confirm which certificate it serves.", true
	case len(kept) > 0:
		return "Connections through " + destinationNames(p, kept) + " can fail: a unit there was left out and did not change.", true
	case r.Step == StepObserve && r.Status == StatusStopped:
		return "The check from the clients' side did not pass: confirm what clients reach.", true
	}
	return "Traffic keeps working.", false
}

// Commands names what a person can type for a stopped or waiting run.
func commands(r Run) string {
	out := "Run trstctl-cli ordered-rollouts run-show " + r.ID + " to see every unit."
	switch {
	case r.Status == StatusStopped && r.Step == StepUndo:
		out += " Then correct the cause and use retry."
	case r.Status == StatusStopped:
		out += " Then correct the cause and use retry, leave one unit out, or take-back."
	default:
		out += " Then bring the destination back, leave the unit out, or take-back."
	}
	return out
}

func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Notices lists what there is to tell about a run as it is now, with the
// destinations that hold it up. certificate names the certificate for a person.
func Notices(p Plan, r Run, waits []Wait, certificate string, now time.Time) []Notice {
	traffic, failing := Traffic(p, r, now)
	join := func(parts ...string) string {
		return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " ")
	}
	switch {
	case r.Step == StepDone:
		if !r.WasStopped {
			return nil
		}
		return []Notice{{Kind: NoticeFinished, Key: "ordered-rollout-finished:" + r.ID, Headline: "Ordered renewal finished",
			Failing: len(r.LeftOut) > 0, Detail: join("The ordered renewal of "+certificate+" finished after it had been stopped.",
				leftOutSentence(p, r), traffic)}}
	case r.Step == StepUndone:
		return []Notice{{Kind: NoticeTakenBack, Key: "ordered-rollout-taken-back:" + r.ID, Headline: "Ordered renewal taken back",
			Failing: failing, Detail: join("The ordered renewal of "+certificate+" was taken back: the old certificate is in service again.",
				traffic, "The new certificate was not revoked; revoke it if you will not use it.",
				"Automatic renewal of this certificate waits until you correct the cause and start a run.")}}
	case r.Step.Over():
		return nil
	case r.Status == StatusStopped:
		var stuck []string
		for _, key := range slices.Sorted(maps.Keys(r.Jobs)) {
			if j := r.Jobs[key]; j.State == JobStopped && j.DestinationID != "" {
				stuck = append(stuck, j.DestinationID)
			}
		}
		due := ReminderDue(r, r.StoppedAt, now)
		headline := "Ordered renewal stopped"
		if due > 0 {
			headline = "Ordered renewal is still stopped"
		}
		return []Notice{{Kind: NoticeStopped, Key: fmt.Sprintf("ordered-rollout-stopped:%s:%d:%d", r.ID, r.StoppedAt.Unix(), due),
			Stuck: stuck, Headline: headline, Failing: failing, Reminder: due,
			Detail: join("The ordered renewal of "+certificate+" stopped.", sentence(r.Why), traffic, commands(r))}}
	case r.Status != StatusRunning:
		return nil
	}
	var out []Notice
	for _, w := range waits {
		if now.Before(w.Heard) {
			continue
		}
		notice := Notice{Kind: NoticeWaiting, Key: fmt.Sprintf("ordered-rollout-waiting:%s:%s:%s:%d", r.ID, w.DestinationID, w.Phase, w.Since.Unix()),
			Stuck: []string{w.DestinationID}, Headline: "Ordered renewal is waiting", Failing: failing}
		says := "is waiting for " + w.Name + "."
		if notice.Reminder = ReminderDue(r, w.Heard, now); notice.Reminder > 0 {
			// The end of the old certificate comes nearer: people hear of it again.
			notice.Key = fmt.Sprintf("ordered-rollout-waits:%s:%s:%s:%d", r.ID, w.DestinationID, w.Phase, notice.Reminder)
			notice.Headline = "Ordered renewal is still waiting"
			says = "still waits for " + w.Name + ". The old certificate stays in service until the run goes on."
		}
		notice.Detail = join("The ordered renewal of "+certificate, says, sentence(w.Why), sentence(w.LookAt),
			"After that the run goes on by itself.", traffic, commands(r))
		out = append(out, notice)
	}
	return out
}

func leftOutSentence(p Plan, r Run) string {
	if len(r.LeftOut) == 0 {
		return ""
	}
	var names []string
	for _, l := range r.LeftOut {
		names = append(names, cmp.Or(l.Name, l.UnitID))
	}
	return "Left out, and still with what they had before: " + strings.Join(names, ", ") + "."
}
