// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Step is where a run is in its order.
type Step string

const (
	StepCheck   Step = "check"
	StepKey     Step = "key"
	StepAdd     Step = "add"
	StepSwitch  Step = "switch"
	StepObserve Step = "observe"
	StepOverlap Step = "overlap"
	StepRemove  Step = "remove"
	StepClose   Step = "close"
	StepUndo    Step = "undo"
	// The four ends.
	StepDone   Step = "done"
	StepUndone Step = "undone"
	StepEnded  Step = "ended"
)

// maxText bounds what an agent or a device says and a person reads.
const maxText = 500

// text keeps what is shown and recorded short and printable.
func text(s string) string {
	out := []rune{}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			c = ' '
		}
		if out = append(out, c); len(out) == maxText {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

func bounded(u Unit) Unit {
	u.ID, u.Name, u.Kind, u.Version = text(u.ID), text(u.Name), text(u.Kind), text(u.Version)
	u.Why, u.Next = text(u.Why), text(u.Next)
	if len(u.Active) > 16 {
		u.Active = u.Active[:16]
	}
	for i := range u.Active {
		u.Active[i] = text(u.Active[i])
	}
	proof := map[string]string{}
	for k, v := range u.Proof {
		if len(proof) == 16 {
			break
		}
		proof[text(k)] = text(v)
	}
	if u.Proof = proof; len(proof) == 0 {
		u.Proof = nil
	}
	return u
}

// Over says whether the run has ended.
func (s Step) Over() bool { return s == StepDone || s == StepUndone || s == StepEnded }

// Status says whether the run moves by itself.
type Status string

const (
	StatusRunning Status = "running"
	StatusPaused  Status = "paused"
	// StatusStopped needs a person: retry, leave a unit out, or take back.
	StatusStopped Status = "stopped"
)

// JobState is one piece of work of the run at one place.
type JobState string

const (
	// JobWanted is to be queued once NotBefore has passed.
	JobWanted  JobState = "wanted"
	JobSent    JobState = "sent"
	JobDone    JobState = "done"
	JobStopped JobState = "stopped"
)

// Job is the work at one destination in one phase. Its key in Run.Jobs is
// JobKey(destination, phase).
type Job struct {
	DestinationID string   `json:"destination_id,omitempty"`
	Phase         Phase    `json:"phase,omitempty"`
	State         JobState `json:"state"`
	// Generation is part of the outbox key, so asking again is a new job and an
	// answer to an older one is ignored.
	Generation int       `json:"generation"`
	Attempts   int       `json:"attempts,omitempty"`
	NotBefore  time.Time `json:"not_before,omitzero"`
	SentAt     time.Time `json:"sent_at,omitzero"`
	Units      []Unit    `json:"units,omitempty"`
	Why        string    `json:"why,omitempty"`
	// WaitingSince is when a unit here was first heard to be waiting, and has been since.
	WaitingSince time.Time `json:"waiting_since,omitzero"`
	// Closed says that the key home's renewal job has ended for good: another
	// try needs a new job, and that makes a new key.
	Closed bool `json:"closed,omitempty"`
}

// Phase names that are not phases of a destination.
const (
	phaseOffer   Phase = "offer"
	phaseKey     Phase = "key"
	phaseObserve Phase = "probe"
)

// JobKey names a job.
func JobKey(destination string, phase Phase) string { return destination + "/" + string(phase) }

// LeftOutUnit is a unit that a person took out of this run, with the reason.
type LeftOutUnit struct {
	DestinationID string    `json:"destination_id"`
	UnitID        string    `json:"unit_id"`
	Name          string    `json:"name,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	At            time.Time `json:"at"`
	// AfterTakeBack says that the unit was left out of the take-back itself, so it
	// may keep the new certificate and its private key.
	AfterTakeBack bool `json:"after_take_back,omitempty"`
	// Undoing says that the run is being taken back only to start over, and asks
	// this unit to undo like the others. It stays left out of what comes after.
	Undoing bool `json:"undoing,omitempty"`
}

// Stop is why a run stopped, and what a person can do about it.
type Stop struct {
	Why  string `json:"why"`
	Next string `json:"next"`
}

// Run is one renewal that goes through a plan. It is the whole state: what is
// recorded after every change is a Run.
type Run struct {
	ID         string `json:"id"`
	RolloutID  string `json:"rollout_id"`
	Revision   int    `json:"revision"`
	IdentityID string `json:"identity_id"`
	Trigger    string `json:"trigger"`
	Compromise bool   `json:"compromise,omitempty"`
	// Sequence counts the recorded changes of this run.
	Sequence int    `json:"sequence"`
	Step     Step   `json:"step"`
	Status   Status `json:"status"`
	Why      string `json:"why,omitempty"`
	Next     string `json:"next,omitempty"`
	// Renewal is the renewal job of the key home as the control plane prepared
	// it when the run started. The engine does not read it.
	Renewal json.RawMessage `json:"renewal,omitempty"`
	Old     *Certificate    `json:"old,omitempty"`
	New     *Certificate    `json:"new,omitempty"`
	// Stage and Index say which destinations of the step are being worked on.
	Stage int             `json:"stage"`
	Index int             `json:"index"`
	Jobs  map[string]*Job `json:"jobs,omitempty"`
	// Offers are the one-time keys of the receivers, by destination.
	Offers map[string]json.RawMessage `json:"offers,omitempty"`
	// Copied lists the destinations for which a sealed key is kept.
	Copied []string `json:"copied,omitempty"`
	// Switched lists the destinations where the new certificate went into
	// service, and Added those where it was put beside the old one.
	Switched []string      `json:"switched,omitempty"`
	Added    []string      `json:"added,omitempty"`
	LeftOut  []LeftOutUnit `json:"left_out,omitempty"`
	Probe    *Probe        `json:"probe,omitempty"`
	// OverlapUntil is when the old certificate may go.
	OverlapUntil time.Time `json:"overlap_until,omitzero"`
	StartedAt    time.Time `json:"started_at"`
	ChangedAt    time.Time `json:"changed_at"`
	StoppedAt    time.Time `json:"stopped_at,omitzero"`
	EndedAt      time.Time `json:"ended_at,omitzero"`
	StepSince    time.Time `json:"step_since"`
	Revoked      bool      `json:"revoked,omitempty"`
	// WasStopped says that the run needed a person once, so its end is news.
	WasStopped bool `json:"was_stopped,omitempty"`
	// Cleaned says that the agents were told to forget what the run left there.
	Cleaned bool `json:"cleaned,omitempty"`
	// Rekey says that the run is being taken back only to start over with a new
	// key.
	Rekey bool `json:"rekey,omitempty"`
	// PausedStop is a stop that happened while a person had the run paused. It
	// shows when the person resumes; no answer ends a pause.
	PausedStop *Stop `json:"paused_stop,omitempty"`
	// Past keeps the generation of jobs that were dropped, so that no job is ever
	// queued twice under one name.
	Past map[string]int `json:"past,omitempty"`
	// Reminded is the last reminder about a stopped run, in days before the end
	// of the old certificate.
	Reminded int `json:"reminded,omitempty"`
}

// Awaits says whether the run still waits for the answer of the job that was
// queued for this destination and phase. A job that was queued before a unit was
// left out, or before the run was taken back or ended, is not awaited.
func (r Run) Awaits(destination string, phase Phase, generation int) bool {
	j := r.Jobs[JobKey(destination, phase)]
	return !r.Step.Over() && j != nil && (j.State == JobSent || j.State == JobWanted) && j.Generation == generation
}

// KeyHomeMayWork says whether the key home is still given its renewal job: in
// every state but an end and a take-back, also after it signed, because the same
// request is what sets the job aside when that did not happen.
func (r Run) KeyHomeMayWork() bool {
	return !r.Step.Over() && r.Step != StepUndo
}

// Clone copies the run so that a change never alters the one it was made from.
func (r Run) Clone() Run {
	out := r
	out.Jobs = make(map[string]*Job, len(r.Jobs))
	for k, j := range r.Jobs {
		c := *j
		c.Units = slices.Clone(j.Units)
		out.Jobs[k] = &c
	}
	out.Offers = maps.Clone(r.Offers)
	out.Past = maps.Clone(r.Past)
	out.Copied = slices.Clone(r.Copied)
	out.Switched = slices.Clone(r.Switched)
	out.Added = slices.Clone(r.Added)
	out.LeftOut = slices.Clone(r.LeftOut)
	return out
}

// Input is one thing that happened.
type Input struct {
	Kind InputKind `json:"kind"`
	// DestinationID, Phase and Generation say which job an answer is for.
	DestinationID string  `json:"destination_id,omitempty"`
	Phase         Phase   `json:"phase,omitempty"`
	Generation    int     `json:"generation,omitempty"`
	Report        *Report `json:"report,omitempty"`
	// Certificate and Copied come with InputIssued.
	Certificate *Certificate `json:"certificate,omitempty"`
	Copied      []string     `json:"copied,omitempty"`
	UnitID      string       `json:"unit_id,omitempty"`
	// Sequence, when a person gives it, is the change of the run that they read.
	Sequence int `json:"sequence,omitempty"`
	// Reason is why a unit is left out, or why the key home failed.
	Reason string `json:"reason,omitempty"`
	// Renewal comes with InputRenewal.
	Renewal json.RawMessage `json:"renewal,omitempty"`
}

// InputKind names what happened.
type InputKind string

const (
	// InputTick lets time pass: an overlap that ended, an old certificate that ran out.
	InputTick InputKind = "tick"
	// InputSent marks work as queued.
	InputSent InputKind = "sent"
	// InputAnswer is what an agent reported for a job.
	InputAnswer InputKind = "answer"
	// InputJobFailed is a job that the agent could not do at all.
	InputJobFailed InputKind = "job_failed"
	// InputIssued is the certificate that the authority signed for the key home.
	InputIssued InputKind = "issued"
	// InputKeyFailed is a renewal job of the key home that failed.
	InputKeyFailed InputKind = "key_failed"
	// InputKeyClosed says that the renewal job of the key home, which failed, has
	// ended for good.
	InputKeyClosed InputKind = "key_closed"
	// InputRenewal replaces the prepared renewal of the key home with a new one.
	InputRenewal InputKind = "renewal"
	// InputKeyInstalled is the key home's report that it installed and serves.
	InputKeyInstalled InputKind = "key_installed"
	InputClosed       InputKind = "closed"
	InputRevoked      InputKind = "revoked"
	InputRetry        InputKind = "retry"
	InputLeaveOut     InputKind = "leave_out"
	InputTakeBack     InputKind = "take_back"
	InputPause        InputKind = "pause"
	InputResume       InputKind = "resume"
	// InputOvertaken is a newer renewal of the same certificate that was asked for
	// while this run is open; Reason says why, Phase is unused.
	InputOvertaken InputKind = "overtaken"
	// InputCompromise says that the old key must be treated as known to others.
	InputCompromise InputKind = "compromise"
	// InputEnd ends the run because its rollout ends; nothing more is asked.
	InputEnd InputKind = "end"
	// InputKeyLost is a sealed copy of the key that is needed and no longer kept,
	// as after a restore.
	InputKeyLost InputKind = "key_lost"
	// InputCleaned marks that the agents of an ended run were told to forget.
	InputCleaned InputKind = "cleaned"
	// InputReminded records a reminder that was sent, in Generation days.
	InputReminded InputKind = "reminded"
)

// WhyOvertaken ends a run that a newer renewal replaced before it changed
// anything.
const WhyOvertaken = "a newer renewal replaced this one before anything changed"

// WhyKeyLost ends a run that lost its copies before anything served the new
// certificate. Whoever settles the run starts a new one, which makes a new key.
const WhyKeyLost = "the sealed copies of the key were no longer kept, as after a restore; a new run makes a new key"

// ErrNotNow refuses a person's act that the state of the run does not allow.
var ErrNotNow = errors.New("the run cannot do this now")

func notNow(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotNow, fmt.Sprintf(format, args...))
}

const (
	maxAttempts = 3
	minAgain    = 5 * time.Second
	maxWorking  = 10 * time.Minute
	maxWaiting  = 15 * time.Minute
	waitDefault = time.Minute
)

func backoff(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 30 * time.Second
	case 2:
		return 2 * time.Minute
	default:
		return 10 * time.Minute
	}
}

// TakeOver keeps in this run the decisions about units that a run before it
// held, when this one starts in its place and nobody asked for it. A destination
// that was left out whole is not asked anything.
func (r *Run) TakeOver(before Run) {
	for _, d := range before.LeftOut {
		d.Undoing, d.AfterTakeBack = false, false
		r.LeftOut = append(r.LeftOut, d)
		if before.LeftOutWhole(d.DestinationID) {
			if j := r.job(d.DestinationID, PhaseCheck); j != nil {
				j.State = JobDone
			}
		}
	}
}

// Start begins a run. The caller gives it an ID that is the same for the same
// renewal request.
func Start(p Plan, id, trigger string, old Certificate, compromise bool, now time.Time) Run {
	r := Run{ID: id, RolloutID: p.ID, Revision: p.Revision, IdentityID: p.IdentityID, Trigger: trigger,
		Compromise: compromise, Step: StepCheck, Status: StatusRunning, Old: &old, Jobs: map[string]*Job{},
		StartedAt: now, ChangedAt: now, StepSince: now}
	for _, d := range p.Destinations() {
		r.want(d.TargetID, PhaseCheck, now)
	}
	return r
}

func (r *Run) want(destination string, phase Phase, notBefore time.Time) {
	key := JobKey(destination, phase)
	if j := r.Jobs[key]; j != nil {
		j.State, j.Generation, j.NotBefore, j.Attempts, j.Why, j.Closed = JobWanted, j.Generation+1, notBefore, 0, "", false
		return
	}
	r.Jobs[key] = &Job{DestinationID: destination, Phase: phase, State: JobWanted, Generation: r.Past[key] + 1, NotBefore: notBefore}
}

// drop forgets a job and keeps its generation.
func (r *Run) drop(key string) {
	if r.Past == nil {
		r.Past = map[string]int{}
	}
	r.Past[key] = r.Jobs[key].Generation
	delete(r.Jobs, key)
}

func (r *Run) job(destination string, phase Phase) *Job { return r.Jobs[JobKey(destination, phase)] }

func (r Run) done(destination string, phase Phase) bool {
	j := r.Jobs[JobKey(destination, phase)]
	return j != nil && j.State == JobDone
}

// LeftOutUnits lists the units of a destination that a person took out.
func (r Run) LeftOutUnits(destination string) []string {
	var out []string
	for _, l := range r.LeftOut {
		if l.DestinationID == destination && !l.Undoing {
			out = append(out, l.UnitID)
		}
	}
	return out
}

// LeftOutWhole says whether every unit that the run knows of a destination was
// left out. Such a destination is asked nothing more and gets no key.
func (r Run) LeftOutWhole(destination string) bool {
	left := r.LeftOutUnits(destination)
	if len(left) == 0 {
		return false
	}
	// Before the first check answered, the destination may have units that
	// nobody has heard of.
	known := r.done(destination, PhaseCheck)
	for _, j := range r.Jobs {
		if j.DestinationID != destination {
			continue
		}
		for _, u := range j.Units {
			if !slices.Contains(left, u.ID) {
				return false
			}
			known = true
		}
	}
	return known
}

// Copies lists the destinations of the order that this run still sends a copy of
// the private key to.
func (r Run) Copies(p Plan) []Target {
	return slices.DeleteFunc(p.Copies(), func(d Target) bool { return r.LeftOutWhole(d.TargetID) })
}

const (
	whyPaused  = "paused by a person"
	nextPaused = "resume when you want it to go on"
)

// pauseWords says that the run is paused and what stopped beneath the pause.
func (r *Run) pauseWords() {
	r.Why, r.Next = whyPaused, nextPaused
	if r.PausedStop != nil {
		r.Why, r.Next = whyPaused+", and since then: "+r.PausedStop.Why, "resume, then retry or take the run back"
	}
}

// stoppedJob says whether some job of the run still needs a person.
func (r Run) stoppedJob() bool {
	return slices.ContainsFunc(slices.Collect(maps.Values(r.Jobs)), func(j *Job) bool { return j.State == JobStopped })
}

// afterKeyHome sets what an answer of the key home leaves as it is: a pause
// stays until a person resumes, and another place that stopped the run keeps
// saying so.
func (r *Run) afterKeyHome(before Run) {
	switch {
	case r.Status == StatusPaused:
		if !r.stoppedJob() {
			r.PausedStop = nil
		}
		r.pauseWords()
	case before.Status == StatusStopped && r.stoppedJob():
		r.Status, r.Why, r.Next = StatusStopped, before.Why, before.Next
	default:
		r.Status, r.Why, r.Next = StatusRunning, "", ""
	}
}

func (r *Run) stop(now time.Time, why, next string) {
	if r.Status == StatusPaused {
		r.PausedStop = &Stop{Why: why, Next: next}
		r.pauseWords()
		return
	}
	r.Status, r.Why, r.Next, r.StoppedAt, r.Reminded, r.WasStopped = StatusStopped, why, next, now, 0, true
}

func (r *Run) goTo(step Step, now time.Time) {
	r.Step, r.Stage, r.Index, r.StepSince, r.Why, r.Next = step, 0, 0, now, "", ""
	if step.Over() {
		r.EndedAt, r.Status, r.PausedStop = now, StatusRunning, nil
		r.stayLeftOut()
	}
}

// Apply returns the run after in happened. It is pure: the same run, input and
// time give the same result. An input that no longer fits, such as a late answer,
// changes nothing; an act of a person that does not fit is refused.
func Apply(p Plan, current Run, in Input, now time.Time) (Run, error) {
	// Looked at here, where one change at a time is made, so that of two people who
	// read the same run only one acts on it.
	if in.Sequence != 0 && in.Sequence != current.Sequence {
		return current, notNow("the run changed since you read it; read it again")
	}
	r := current.Clone()
	if r.Step.Over() {
		switch in.Kind {
		case InputRetry, InputLeaveOut, InputTakeBack, InputPause, InputResume:
			return current, notNow("this run has ended")
		case InputRevoked:
			r.Revoked = true
			return finish(current, r, now), nil
		case InputCleaned:
			r.Cleaned = true
			return finish(current, r, now), nil
		}
		return current, nil
	}
	switch in.Kind {
	case InputTick, InputClosed:
		if in.Kind == InputClosed && r.Step == StepClose && r.Status == StatusRunning {
			r.goTo(StepDone, now)
		}
	case InputSent:
		j := r.job(in.DestinationID, in.Phase)
		if j == nil || j.State != JobWanted || j.Generation != in.Generation {
			return current, nil
		}
		j.State, j.SentAt = JobSent, now
	case InputAnswer, InputJobFailed:
		if !r.answer(p, in, now) {
			return current, nil
		}
	case InputIssued:
		if r.Step != StepKey || in.Certificate == nil {
			return current, nil
		}
		cert := *in.Certificate
		r.New, r.Copied = &cert, slices.Clone(in.Copied)
		for _, d := range r.Copies(p) {
			if !slices.Contains(r.Copied, d.TargetID) {
				r.stop(now, "the key home sent no copy of the key for "+d.TargetName, "take the run back and check the agent of the key home")
				return finish(current, r, now), nil
			}
		}
		if j := r.job(p.KeyHome, phaseKey); j != nil {
			j.State = JobDone
		}
		r.goTo(StepAdd, now)
		r.afterKeyHome(current)
	case InputKeyFailed:
		var j *Job
		switch r.Step {
		case StepKey:
			j = r.job(p.KeyHome, phaseKey)
		case StepSwitch:
			j = r.job(p.KeyHome, PhaseSwitch)
		}
		// The first reason stands: a second word about the same failure is general.
		if j == nil || j.State == JobDone || j.State == JobStopped {
			return current, nil
		}
		j.State, j.Why = JobStopped, text(in.Reason)
		r.stop(now, cmp.Or(text(in.Reason), "the key home could not renew"), "look at the agent of the key home, then retry, or take the run back")
	case InputKeyClosed:
		j := r.keyJob(p)
		if j == nil || j.State != JobStopped || j.Closed {
			return current, nil
		}
		j.Closed = true
		next := "correct it and retry, which starts over with a new key, or take the run back"
		if len(r.Switched) > 0 {
			next = "take the run back, then renew again: a retry cannot help, because the renewal job that made this key has ended"
		}
		if r.PausedStop != nil {
			r.PausedStop.Next = next
		} else {
			r.Next = next
		}
	case InputRenewal:
		if r.Step != StepKey || len(in.Renewal) == 0 {
			return current, nil
		}
		r.Renewal = slices.Clone(in.Renewal)
	case InputKeyInstalled:
		if r.Step != StepSwitch || r.done(p.KeyHome, PhaseSwitch) {
			return current, nil
		}
		j := r.job(p.KeyHome, PhaseSwitch)
		if j == nil {
			return current, nil
		}
		j.State = JobDone
		r.markSwitched(p.KeyHome)
		r.keyHomeServes(p, j, now)
		r.afterKeyHome(current)
	case InputRevoked:
		r.Revoked = true
	case InputRetry:
		if r.Status != StatusStopped {
			return current, notNow("only a stopped run can be retried")
		}
		if j := r.keyJob(p); j != nil && j.Closed {
			if len(r.Switched) > 0 {
				return current, notNow("a server serves the new certificate and the renewal job that made its key has ended: take the run back, then renew again")
			}
			if r.Step == StepSwitch {
				// What was put beside the old certificate leaves first.
				leftOut := slices.Clone(r.LeftOut)
				r.takeBack(p, now)
				// What takeBack counts in again is asked to undo, and no more.
				for i := range leftOut {
					leftOut[i].Undoing = leftOut[i].Undoing || r.mayBeChanged(leftOut[i].DestinationID)
				}
				r.LeftOut = leftOut
				r.Rekey, r.Why = true, "starting over with a new key"
				break
			}
		}
		for _, j := range r.Jobs {
			if j.State != JobStopped {
				continue
			}
			r.want(j.DestinationID, j.Phase, now)
		}
		r.Status, r.Why, r.Next = StatusRunning, "", ""
	case InputLeaveOut:
		if err := r.leaveOut(p, in, now); err != nil {
			return current, err
		}
	case InputTakeBack:
		if r.Step == StepUndo && r.Rekey {
			r.Rekey, r.Why = false, ""
			r.LeftOut = slices.DeleteFunc(r.LeftOut, func(l LeftOutUnit) bool { return l.Undoing })
			break
		}
		if r.Step == StepUndo {
			return current, notNow("the run is already being taken back")
		}
		if r.Step == StepClose {
			return current, notNow("the old certificate has left; renew again to replace the new one")
		}
		r.takeBack(p, now)
	case InputPause:
		if r.Status != StatusRunning {
			return current, notNow("only a running run can be paused")
		}
		r.Status, r.Why, r.Next = StatusPaused, whyPaused, nextPaused
	case InputResume:
		if r.Status != StatusPaused {
			return current, notNow("only a paused run can be resumed")
		}
		r.Status, r.Why, r.Next = StatusRunning, "", ""
		if held := r.PausedStop; held != nil {
			r.PausedStop = nil
			r.stop(now, held.Why, held.Next)
		}
	case InputOvertaken:
		switch r.Step {
		case StepCheck, StepKey:
			// Nothing was changed anywhere, so the newer request takes its place.
			r.goTo(StepEnded, now)
			r.Why = WhyOvertaken
		case StepOverlap:
			r.OverlapUntil = now
		default:
			return current, nil
		}
	case InputCompromise:
		if r.Compromise {
			return current, nil
		}
		r.Compromise = true
		if r.Step == StepOverlap {
			r.OverlapUntil = minTime(r.OverlapUntil, r.StepSince.Add(p.CompromiseOverlap))
		}
	case InputEnd:
		r.goTo(StepEnded, now)
		r.Why = "the rollout was ended"
	case InputKeyLost:
		if r.Step != StepAdd && r.Step != StepSwitch {
			return current, nil
		}
		// Only a step that the run waits for misses its copy.
		if in.DestinationID != "" && !r.Awaits(in.DestinationID, in.Phase, in.Generation) {
			return current, nil
		}
		if len(r.Switched) == 0 {
			r.goTo(StepEnded, now)
			r.Why = WhyKeyLost
		} else {
			r.stop(now, "the sealed copy of the key for a destination is no longer kept, as after a restore",
				"take the run back, then renew again with a new key")
		}
	case InputReminded:
		r.Reminded = in.Generation
	default:
		return current, fmt.Errorf("unknown input %q", in.Kind)
	}
	r.advance(p, now)
	return finish(current, r, now), nil
}

// finish counts a change, and only a change.
func finish(before, after Run, now time.Time) Run {
	a, errA := json.Marshal(before)
	b, errB := json.Marshal(after)
	if errA == nil && errB == nil && string(a) == string(b) {
		return before
	}
	after.Sequence, after.ChangedAt = before.Sequence+1, now
	return after
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (r *Run) markSwitched(destination string) {
	if !slices.Contains(r.Switched, destination) {
		r.Switched = append(r.Switched, destination)
	}
}

// keyHomeServes notes what the key home serves after its renewal job installed the
// new certificate. That job reports no units, unlike a step at another destination.
func (r *Run) keyHomeServes(p Plan, j *Job, now time.Time) {
	if r.New == nil {
		return
	}
	home, _, _ := p.Destination(p.KeyHome)
	units := []Unit{{ID: home.TargetID, Name: home.TargetName, Kind: "server"}}
	if check := r.job(p.KeyHome, PhaseCheck); check != nil && len(check.Units) > 0 {
		units = slices.Clone(check.Units)
	}
	for i := range units {
		units[i].State, units[i].Active, units[i].At = UnitDone, []string{r.New.Fingerprint}, now
		units[i].Why, units[i].Next, units[i].Proof = "", "", nil
	}
	j.Units = units
}

// answer takes in what an agent said about one job and says whether it was
// expected.
func (r *Run) answer(p Plan, in Input, now time.Time) bool {
	j := r.job(in.DestinationID, in.Phase)
	// An agent can take and answer a job before it is marked as sent. Only a job
	// that was queued has a generation that an answer can name.
	if j == nil || (j.State != JobSent && j.State != JobWanted) || j.Generation != in.Generation {
		return false
	}
	if in.Kind == InputJobFailed {
		r.failed(p, j, cmp.Or(text(in.Reason), "the agent could not do the job"), false, now)
		return true
	}
	rep := in.Report
	switch {
	case rep == nil:
		r.failed(p, j, "the agent sent no answer", false, now)
	case rep.Error != "":
		r.failed(p, j, cmp.Or(text(rep.Error), "the agent gave no reason"), rep.Refused, now)
	case in.Phase == phaseOffer:
		if len(rep.Offer) == 0 {
			r.failed(p, j, "the agent sent no one-time key", false, now)
			return true
		}
		if r.Offers == nil {
			r.Offers = map[string]json.RawMessage{}
		}
		r.Offers[in.DestinationID] = slices.Clone(rep.Offer)
		j.State = JobDone
	case in.Phase == phaseObserve:
		if rep.Probe == nil || r.New == nil || rep.Probe.Fingerprint != r.New.Fingerprint {
			got := "nothing"
			if rep.Probe != nil && rep.Probe.Fingerprint != "" {
				got = "the certificate " + text(rep.Probe.Fingerprint)
			}
			r.failed(p, j, "a fresh connection got "+got+", not the new certificate", false, now)
			return true
		}
		probe := *rep.Probe
		probe.From, probe.FromAddress = text(probe.From), text(probe.FromAddress)
		probe.To, probe.ServerName = text(probe.To), text(probe.ServerName)
		r.Probe, j.State = &probe, JobDone
	default:
		r.units(p, j, rep.Answer, now)
	}
	return true
}

func (r *Run) failed(p Plan, j *Job, why string, refused bool, now time.Time) {
	j.Why = why
	j.Attempts++
	if !refused && j.Attempts < maxAttempts {
		j.State, j.Generation, j.NotBefore = JobWanted, j.Generation+1, now.Add(backoff(j.Attempts))
		return
	}
	j.State = JobStopped
	r.stop(now, r.describe(p, j)+": "+why, "correct it and retry, or take the run back")
}

func (r Run) describe(p Plan, j *Job) string {
	if j.Phase == phaseObserve {
		return "the fresh connection"
	}
	d, _, _ := p.Destination(j.DestinationID)
	return cmp.Or(d.TargetName, j.DestinationID) + " (" + string(j.Phase) + ")"
}

// units reads an answer about the units of a destination. The destination is
// done only when every unit that was not left out says so.
func (r *Run) units(p Plan, j *Job, a *Answer, now time.Time) {
	if a == nil || len(a.Units) == 0 {
		r.failed(p, j, "the answer names no unit", false, now)
		return
	}
	if len(a.Units) > MaxUnits {
		r.failed(p, j, "the answer names more units than a rollout can follow", true, now)
		return
	}
	// A unit that was asked for once stays in the list until a person leaves it
	// out: a later answer that omits it does not make it done.
	known := map[string]Unit{}
	for _, u := range j.Units {
		known[u.ID] = u
	}
	for _, u := range a.Units {
		u = bounded(u)
		// The control plane's clock, not the agent's, says when this was heard.
		u.At = now
		known[u.ID] = u
	}
	left := r.LeftOutUnits(j.DestinationID)
	j.Units = j.Units[:0]
	for _, id := range slices.Sorted(maps.Keys(known)) {
		if !slices.Contains(left, id) {
			j.Units = append(j.Units, known[id])
		}
	}
	fit(j.Units)
	r.settle(p, j, a.Again, now)
}

// settle derives the state of a job from its units. The worst unit decides.
func (r *Run) settle(p Plan, j *Job, again time.Duration, now time.Time) {
	count := map[UnitState]int{}
	var first Unit
	rank := map[UnitState]int{UnitDone: 0, UnitWorking: 1, UnitWaiting: 2, UnitFailed: 3, UnitRefused: 4}
	for _, u := range j.Units {
		state := u.State
		if _, ok := rank[state]; !ok {
			state = UnitFailed
		}
		count[state]++
		if rank[state] > rank[first.State] || first.ID == "" {
			first = u
		}
	}
	name := cmp.Or(first.Name, first.ID)
	if count[UnitWaiting] == 0 {
		j.WaitingSince = time.Time{}
	} else if j.WaitingSince.IsZero() {
		j.WaitingSince = now
	}
	switch {
	case count[UnitRefused] > 0:
		r.failed(p, j, name+": "+cmp.Or(first.Why, "refused"), true, now)
	case count[UnitFailed] > 0:
		r.failed(p, j, name+": "+cmp.Or(first.Why, "failed"), false, now)
	case count[UnitWaiting] > 0:
		wait := min(max(cmp.Or(again, waitDefault), minAgain), maxWaiting)
		j.State, j.Generation, j.NotBefore, j.Why = JobWanted, j.Generation+1, now.Add(wait), name+": "+cmp.Or(first.Why, "cannot be asked now")
	case count[UnitWorking] > 0:
		wait := min(max(again, minAgain), maxWorking)
		j.State, j.Generation, j.NotBefore, j.Why = JobWanted, j.Generation+1, now.Add(wait), ""
	default:
		j.State, j.Why = JobDone, ""
	}
}

func (r *Run) leaveOut(p Plan, in Input, now time.Time) error {
	if r.Status == StatusRunning && r.Step != StepCheck {
		// Allowed also while the run waits for an offline unit.
		if j := r.job(in.DestinationID, r.phaseOf()); j == nil || j.State == JobDone {
			return notNow("this unit is not waiting for anything")
		}
	}
	if in.Reason == "" {
		return notNow("say why the unit is left out")
	}
	if in.DestinationID == p.KeyHome {
		return notNow("the key is made at this destination; take the run back instead")
	}
	name, found := "", false
	for _, j := range r.Jobs {
		if j.DestinationID != in.DestinationID {
			continue
		}
		for _, u := range j.Units {
			if u.ID == in.UnitID {
				name, found = u.Name, true
			}
		}
	}
	if !found {
		return notNow("the run knows no unit %q there", in.UnitID)
	}
	if slices.Contains(r.LeftOutUnits(in.DestinationID), in.UnitID) {
		return notNow("this unit is left out already")
	}
	// One entry for one unit: what is said now takes the place of what was said.
	r.LeftOut = slices.DeleteFunc(r.LeftOut, func(l LeftOutUnit) bool { return l.DestinationID == in.DestinationID && l.UnitID == in.UnitID })
	r.LeftOut = append(r.LeftOut, LeftOutUnit{DestinationID: in.DestinationID, UnitID: in.UnitID, Name: name, Reason: in.Reason, At: now,
		AfterTakeBack: r.Step == StepUndo})
	resume := r.Status == StatusStopped
	whole := r.LeftOutWhole(in.DestinationID)
	for _, j := range r.Jobs {
		if j.DestinationID != in.DestinationID || j.State == JobDone {
			continue
		}
		j.Units = slices.DeleteFunc(j.Units, func(u Unit) bool { return u.ID == in.UnitID })
		if whole {
			j.State, j.Why = JobDone, ""
			continue
		}
		// Ask again without it, also where a job is queued that still names it.
		r.want(j.DestinationID, j.Phase, now)
	}
	if resume && !r.stoppedJob() {
		r.Status, r.Why, r.Next = StatusRunning, "", ""
	}
	// What stopped beneath a pause may have been this unit.
	if r.PausedStop != nil && !r.stoppedJob() {
		r.PausedStop = nil
		r.pauseWords()
	}
	return nil
}

// phaseOf is the phase that the current step asks of destinations.
func (r Run) phaseOf() Phase {
	switch r.Step {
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

// asked says whether a destination was given this phase, so that it may have
// changed, also when nothing was heard.
func (r Run) asked(destination string, phase Phase) bool {
	j := r.Jobs[JobKey(destination, phase)]
	return r.Past[JobKey(destination, phase)] > 0 || j != nil && (!j.SentAt.IsZero() || j.Attempts > 0 || len(j.Units) > 0)
}

// mayBeChanged says whether this run may have put the new certificate, or a part
// of the change, on a destination.
func (r Run) mayBeChanged(destination string) bool {
	return r.asked(destination, PhaseAdd) || r.asked(destination, PhaseSwitch)
}

// LeaveOutWords says what becomes of a unit of a destination that is left out
// now. A person approves these words.
func (r Run) LeaveOutWords(destination string) string {
	switch {
	case r.Step == StepUndo:
		return "It is not taken back: it may keep the new certificate and its private key, and connections through it can fail."
	case r.mayBeChanged(destination):
		return "It may already hold the new certificate, with its private key, or a part of the change. " +
			"This run asks it nothing more, and connections through it can fail."
	}
	return "It keeps the old certificate, and connections through it can fail."
}

// keptNew names the units that were left out of a take-back after they had been
// changed: they may still hold the new certificate.
func (r Run) keptNew(p Plan) []string {
	var out []string
	for _, l := range r.LeftOut {
		if !l.AfterTakeBack {
			continue
		}
		d, _, _ := p.Destination(l.DestinationID)
		name := cmp.Or(l.Name, l.UnitID)
		if d.TargetName != "" && d.TargetName != name {
			name += " at " + d.TargetName
		}
		out = append(out, name)
	}
	return out
}

// takeBack brings every place that was touched back to the old certificate:
// first what serves, in the reverse order, then what stands beside.
func (r *Run) takeBack(p Plan, now time.Time) {
	// A destination whose job was queued may have acted although nothing was heard.
	touched := func(id string, phase Phase) bool {
		j := r.job(id, phase)
		return j != nil && (j.State != JobWanted || j.Generation > 1)
	}
	// What was left out after it may have changed is asked to go back as well, so
	// it is not left out any more. A person can leave it out again.
	r.LeftOut = slices.DeleteFunc(slices.Clone(r.LeftOut), func(l LeftOutUnit) bool { return r.mayBeChanged(l.DestinationID) })
	for _, d := range p.Destinations() {
		if touched(d.TargetID, PhaseSwitch) {
			r.markSwitched(d.TargetID)
		}
		if touched(d.TargetID, PhaseAdd) && !slices.Contains(r.Added, d.TargetID) {
			r.Added = append(r.Added, d.TargetID)
		}
	}
	for key, j := range r.Jobs {
		if j.State != JobDone && j.Phase != phaseOffer && j.Phase != phaseKey {
			r.drop(key)
		}
	}
	r.goTo(StepUndo, now)
	r.Status, r.PausedStop = StatusRunning, nil
}

// keyJob is the job of the key home that the current step waits for.
func (r Run) keyJob(p Plan) *Job {
	switch r.Step {
	case StepKey:
		return r.Jobs[JobKey(p.KeyHome, phaseKey)]
	case StepSwitch:
		return r.Jobs[JobKey(p.KeyHome, PhaseSwitch)]
	}
	return nil
}

// startOver goes back to before the key, after everything that was changed has
// been taken back. The checks stand. A destination that was undone dropped its
// one-time key with that, so it is asked for a new offer.
func (r *Run) startOver(p Plan, now time.Time) {
	for _, d := range p.Copies() {
		if r.Jobs[JobKey(d.TargetID, PhaseUndo)] != nil {
			delete(r.Offers, d.TargetID)
			if r.Jobs[JobKey(d.TargetID, phaseOffer)] != nil {
				r.drop(JobKey(d.TargetID, phaseOffer))
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(r.Jobs)) {
		if phase := r.Jobs[key].Phase; phase != PhaseCheck && phase != phaseOffer {
			r.drop(key)
		}
	}
	r.stayLeftOut()
	for i := range r.LeftOut {
		r.LeftOut[i].AfterTakeBack = false
	}
	r.New, r.Copied, r.Switched, r.Added, r.Probe, r.Rekey = nil, nil, nil, nil, nil, false
	r.goTo(StepCheck, now)
}

// stayLeftOut leaves out again whatever a person left out of this run, also
// what was asked to undo so that the run could start over.
func (r *Run) stayLeftOut() {
	for i := range r.LeftOut {
		if r.LeftOut[i].Undoing {
			r.LeftOut[i].Undoing, r.LeftOut[i].AfterTakeBack = false, false
		}
	}
}

// advance moves through every step whose work is complete.
func (r *Run) advance(p Plan, now time.Time) {
	for !r.Step.Over() && r.Status == StatusRunning {
		before, stage, index := r.Step, r.Stage, r.Index
		r.advanceOne(p, now)
		if r.Step == before && r.Stage == stage && r.Index == index {
			return
		}
	}
}

func (r *Run) need(destination string, phase Phase, now time.Time) bool {
	if r.LeftOutWhole(destination) {
		return true
	}
	if j := r.job(destination, phase); j != nil {
		return j.State == JobDone
	}
	r.want(destination, phase, now)
	return false
}

func (r *Run) allStages(p Plan, mode Mode, phase Phase, now time.Time) bool {
	stages := p.stages(mode)
	if r.Stage >= len(stages) {
		return true
	}
	stage := stages[r.Stage]
	if mode == ModeServe && !stage.Together {
		d := stage.Destinations[r.Index]
		if r.need(d.TargetID, phase, now) {
			r.Index++
			if r.Index >= len(stage.Destinations) {
				r.Stage, r.Index = r.Stage+1, 0
			}
		}
		return false
	}
	all := true
	for _, d := range stage.Destinations {
		if !r.need(d.TargetID, phase, now) {
			all = false
		}
	}
	if all {
		r.Stage++
	}
	return false
}

func (r *Run) advanceOne(p Plan, now time.Time) {
	switch r.Step {
	case StepCheck:
		// The host that gives its key away says first whether it may: no one-time
		// key is asked for before it did.
		if !r.done(p.KeyHome, PhaseCheck) {
			return
		}
		for _, d := range r.Copies(p) {
			r.need(d.TargetID, phaseOffer, now)
		}
		for _, j := range r.Jobs {
			if j.State != JobDone {
				return
			}
		}
		r.goTo(StepKey, now)
		r.want(p.KeyHome, phaseKey, now)
	case StepKey:
		// InputIssued moves on.
	case StepAdd:
		if r.allStages(p, ModeBeside, PhaseAdd, now) {
			for _, stage := range p.stages(ModeBeside) {
				for _, d := range stage.Destinations {
					r.Added = append(r.Added, d.TargetID)
				}
			}
			r.goTo(StepSwitch, now)
		}
	case StepSwitch:
		if r.allStages(p, ModeServe, PhaseSwitch, now) {
			r.goTo(StepObserve, now)
			return
		}
		for _, j := range r.Jobs {
			if j.Phase == PhaseSwitch && j.State == JobDone {
				r.markSwitched(j.DestinationID)
			}
		}
	case StepObserve:
		if p.Observe != nil && !r.need("", phaseObserve, now) {
			return
		}
		all := true
		for _, stage := range p.stages(ModeBeside) {
			for _, d := range stage.Destinations {
				if !r.need(d.TargetID, PhaseObserve, now) {
					all = false
				}
			}
		}
		if !all {
			return
		}
		for _, d := range p.Destinations() {
			r.markSwitched(d.TargetID)
		}
		overlap := p.Overlap
		if r.Compromise {
			overlap = p.CompromiseOverlap
		}
		r.goTo(StepOverlap, now)
		r.OverlapUntil = now.Add(overlap)
	case StepOverlap:
		if r.Old != nil && !r.Old.NotAfter.IsZero() {
			// A certificate that ended inspects nothing; waiting longer keeps nothing.
			r.OverlapUntil = minTime(r.OverlapUntil, r.Old.NotAfter)
		}
		if !now.Before(r.OverlapUntil) {
			r.goTo(StepRemove, now)
		}
	case StepRemove:
		if r.allStages(p, ModeBeside, PhaseRemove, now) {
			r.goTo(StepClose, now)
		}
	case StepClose:
		// InputClosed moves on, after the record and the revocation.
	case StepUndo:
		destinations := p.Destinations()
		for i := len(destinations) - 1; i >= 0; i-- {
			d := destinations[i]
			if _, mode, _ := p.Destination(d.TargetID); mode != ModeServe || !slices.Contains(r.Switched, d.TargetID) {
				continue
			}
			if !r.need(d.TargetID, PhaseUndo, now) {
				return
			}
		}
		all := true
		for _, d := range destinations {
			if _, mode, _ := p.Destination(d.TargetID); mode != ModeBeside || !slices.Contains(r.Added, d.TargetID) {
				continue
			}
			if !r.need(d.TargetID, PhaseUndo, now) {
				all = false
			}
		}
		switch {
		case all && r.Rekey:
			r.startOver(p, now)
		case all:
			r.goTo(StepUndone, now)
			if r.New != nil {
				r.Next = "the new certificate was not revoked; revoke it if you will not use it"
			}
			if kept := r.keptNew(p); len(kept) > 0 {
				r.Why = "these were left out of the take-back and may keep the new certificate and its key: " + strings.Join(kept, ", ")
			}
		}
	}
}
