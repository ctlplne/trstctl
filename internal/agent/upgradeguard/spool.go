// SPDX-License-Identifier: BUSL-1.1

// Package upgradeguard places a new agent build and takes it back when it does
// not work.
//
// Two programs share a few folders. The agent, which may run without root,
// writes a signed build and a request into the inbox and, once it runs, a
// health note after every heartbeat that the control plane accepted. The guard,
// which runs with the rights to replace the program and is always the build
// that was working before, checks the signature again, swaps the program,
// restarts the agent and waits for the health note. Without it the previous
// build is put back. Every step is written down first, so that a power cut at
// any point resumes to a working agent.
package upgradeguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Layout names the folders. Inbox belongs to the agent; Outbox and State
// belong to the guard, and their parent too, so that the agent's account can
// neither swap a folder for a link nor forge a result.
type Layout struct {
	Root string
}

// DefaultLayout is where the packages put the folders.
func DefaultLayout() Layout {
	switch runtime.GOOS {
	case "windows":
		return Layout{Root: filepath.Join(programData(), "trstctl", "upgrade")}
	case "darwin":
		return Layout{Root: "/var/db/trstctl-agent-upgrade"}
	}
	return Layout{Root: "/var/lib/trstctl-agent-upgrade"}
}

func (l Layout) Inbox() string  { return filepath.Join(l.Root, "inbox") }
func (l Layout) Outbox() string { return filepath.Join(l.Root, "outbox") }
func (l Layout) State() string  { return filepath.Join(l.Root, "state") }

// Staged is where the agent puts the build that it downloaded.
func (l Layout) Staged() string { return filepath.Join(l.Inbox(), "artifact") }

// RequestFile is what starts the guard.
func (l Layout) RequestFile() string { return filepath.Join(l.Inbox(), "request.json") }
func (l Layout) healthFile() string  { return filepath.Join(l.Inbox(), "health.json") }
func (l Layout) resultFile() string  { return filepath.Join(l.Outbox(), "result.json") }
func (l Layout) journalFile() string { return filepath.Join(l.State(), "journal.json") }
func (l Layout) historyFile() string { return filepath.Join(l.State(), "history.json") }
func (l Layout) incoming() string    { return filepath.Join(l.State(), "incoming") }

// Previous is the build that ran before the latest upgrade.
func (l Layout) Previous() string { return filepath.Join(l.State(), "previous") }

// GuardCopy is the program that finishes an interrupted upgrade: a copy of the
// build that was working before it.
func (l Layout) GuardCopy() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(l.State(), "guard.exe")
	}
	return filepath.Join(l.State(), "guard")
}

// Request is everything the guard takes from the agent besides the build. The
// signature covers the version and the build's bytes; the rest only labels the
// report.
type Request struct {
	CampaignID string `json:"campaign_id"`
	Round      int    `json:"round"`
	Version    string `json:"version"`
	Signature  string `json:"signature"`
	// ControlPlane is the address the agent reaches. The guard only checks
	// whether it answers, to tell a broken build from a control plane that is
	// down.
	ControlPlane string `json:"control_plane,omitempty"`
	// Previous is the release that the rollout takes the fleet away from.
	Previous string `json:"previous_version,omitempty"`
}

// Usable reports whether the folders that setup makes are there.
func (l Layout) Usable() bool {
	for _, dir := range []string{l.Inbox(), l.Outbox()} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// Result statuses.
const (
	ResultUpgraded   = "upgraded"
	ResultRolledBack = "rolled_back"
	ResultRefused    = "refused"
	// ResultSuperseded: a release was put on the machine by other means, which
	// the guard does not undo.
	ResultSuperseded = "superseded"
)

// Result is what became of the latest request.
type Result struct {
	Status          string    `json:"status"`
	CampaignID      string    `json:"campaign_id"`
	Round           int       `json:"round"`
	Version         string    `json:"version"`
	PreviousVersion string    `json:"previous_version,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	At              time.Time `json:"at"`
}

// Submit hands the staged build to the guard. The request is written last,
// because its appearance starts the guard.
func (l Layout) Submit(r Request) error {
	if err := os.Remove(l.healthFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeDocument(l.RequestFile(), 0o600, r)
}

// LatestResult returns the guard's latest result, if it wrote one.
func (l Layout) LatestResult() (Result, bool) {
	var r Result
	if err := readDocument(l.resultFile(), &r); err != nil {
		return Result{}, false
	}
	return r, true
}

// Health is what the running agent says about itself.
type Health struct {
	Version   string    `json:"version"`
	PID       int       `json:"pid"`
	FirstBeat time.Time `json:"first_beat"`
	LastBeat  time.Time `json:"last_beat"`
	// IntervalSeconds is how far apart the control plane asks for heartbeats.
	IntervalSeconds int64 `json:"interval_seconds,omitempty"`
}

// RecordHeartbeat notes an accepted heartbeat of this process. A new process
// starts a new note, so that a build that keeps restarting never looks steady.
func (l Layout) RecordHeartbeat(version string, pid int, interval time.Duration, now time.Time) error {
	h := Health{}
	_ = readDocument(l.healthFile(), &h)
	if h.Version != version || h.PID != pid {
		h = Health{Version: version, PID: pid, FirstBeat: now}
	}
	h.LastBeat, h.IntervalSeconds = now, int64(interval/time.Second)
	return writeDocument(l.healthFile(), 0o644, h)
}
