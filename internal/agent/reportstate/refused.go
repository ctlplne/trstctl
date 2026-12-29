// SPDX-License-Identifier: BUSL-1.1

package reportstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// refusalFile remembers that the control plane refused the retained report. It
// holds numbers and times only, never anything the report says, so it needs no
// seal and the operator can read it.
const refusalFile = "pending.refused"

type refusal struct {
	JobID   int64     `json:"job_id"`
	Attempt int       `json:"attempt"`
	Since   time.Time `json:"since"`
}

// NoteRefused records that the control plane refused value and returns when it
// first did so. A refusal of another report starts again.
func (s *Store) NoteRefused(value Observation, now time.Time) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return time.Time{}, fs.ErrClosed
	}
	if known, ok := s.readRefusal(); ok && known.JobID == value.JobID && known.Attempt == value.Attempt {
		return known.Since, nil
	}
	note := refusal{JobID: value.JobID, Attempt: value.Attempt, Since: now.UTC()}
	encoded, err := json.Marshal(note)
	if err != nil {
		return time.Time{}, err
	}
	if err := s.root.WriteFile(refusalFile, encoded, 0o600); err != nil {
		return time.Time{}, err
	}
	return note.Since, nil
}

// SetAsideRefused moves the retained report value aside, intact and unsent, so
// that the agent claims work again. It is for a report that opens but that the
// control plane keeps refusing. The agent decides this after a bounded time;
// an operator decides it with the flag.
func (s *Store) SetAsideRefused(value Observation, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", fs.ErrClosed
	}
	pending, err := s.read()
	if err != nil {
		return "", err
	}
	if pending == nil {
		return "", errors.New("reportstate: no pending report to set aside")
	}
	defer pending.Destroy()
	if !same(*pending, value) {
		return "", errors.New("reportstate: the pending report is not the one that was refused")
	}
	return s.setAsideKept(now)
}

// setAsideKept moves pending.state aside and forgets the refusal that belonged to it.
func (s *Store) setAsideKept(now time.Time) (string, error) {
	path, err := s.setAside(now)
	if err != nil {
		return "", err
	}
	if err := s.root.Remove(refusalFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return path, fmt.Errorf("reportstate: report set aside to %s, but its refusal note stays: %w", path, err)
	}
	return path, nil
}

// refusedPending says whether the report in pending.state is one that the
// control plane refused.
func (s *Store) refusedPending(pending *Observation) bool {
	known, ok := s.readRefusal()
	return ok && pending != nil && known.JobID == pending.JobID && known.Attempt == pending.Attempt
}

func (s *Store) readRefusal() (refusal, bool) {
	raw, err := s.root.ReadFile(refusalFile)
	if err != nil {
		return refusal{}, false
	}
	var known refusal
	if json.Unmarshal(raw, &known) != nil {
		return refusal{}, false
	}
	return known, true
}
