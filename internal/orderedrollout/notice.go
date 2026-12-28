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

// Notices lists what there is to tell about a run as it is now. certificate names
// the certificate for a person.
func Notices(p Plan, r Run, certificate string, now time.Time) []Notice {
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
		due := ReminderDue(r, now)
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
	due := ReminderDue(r, now)
	for _, key := range waiting(r) {
		j := r.Jobs[key]
		if now.Sub(j.WaitingSince) < WaitingNoticeAfter {
			continue
		}
		name := cmp.Or(destinationNames(p, []string{j.DestinationID}), "the fresh connection")
		if due > 0 {
			// The end of the old certificate comes nearer: people hear of it again.
			out = append(out, Notice{Kind: NoticeWaiting, Key: fmt.Sprintf("ordered-rollout-waits:%s:%s:%d", r.ID, key, due),
				Stuck: []string{j.DestinationID}, Headline: "Ordered renewal is still waiting", Failing: failing, Reminder: due,
				Detail: join("The ordered renewal of "+certificate+" still waits for "+name+".", sentence(j.Why),
					"The old certificate stays in service until the run goes on.", traffic, commands(r))})
			continue
		}
		out = append(out, Notice{Kind: NoticeWaiting, Key: fmt.Sprintf("ordered-rollout-waiting:%s:%s:%d", r.ID, key, j.WaitingSince.Unix()),
			Stuck: []string{j.DestinationID}, Headline: "Ordered renewal is waiting", Failing: failing,
			Detail: join("The ordered renewal of "+certificate+" is waiting for "+name+".", sentence(j.Why),
				"It goes on by itself when the unit answers.", traffic, commands(r))})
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
