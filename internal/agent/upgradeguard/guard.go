// SPDX-License-Identifier: BUSL-1.1

package upgradeguard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
)

// Phases of the journal. Each is written before the step it names.
const (
	phasePreparing   = "preparing"
	phaseInstalling  = "installing"
	phaseWatching    = "watching"
	phaseRollingBack = "rolling_back"
)

// The default patience of the guard.
const (
	// DefaultWindow is how long a new build has to become healthy.
	DefaultWindow = 3 * time.Minute
	// DefaultSettle is how long it must keep its heartbeats, in one process.
	DefaultSettle = time.Minute
	// DefaultOutageWindow bounds the wait while the control plane does not
	// answer at all.
	DefaultOutageWindow = 30 * time.Minute
	// maxStarts is how often an interrupted watch resumes before the guard
	// stops trusting the new build: a machine that keeps restarting under it.
	maxStarts = 3
)

type journal struct {
	Request         Request `json:"request"`
	Phase           string  `json:"phase"`
	PreviousVersion string  `json:"previous_version"`
	PreviousSHA256  string  `json:"previous_sha256"`
	NewSHA256       string  `json:"new_sha256"`
	Starts          int     `json:"starts"`
	Reason          string  `json:"reason,omitempty"`
}

// Guard performs one upgrade, or finishes one that was interrupted.
type Guard struct {
	Layout Layout
	// Binary is the program that the service starts.
	Binary string
	// Consent is read from the administrator's file.
	Consent Consent
	// Version reports which build a program file is.
	Version func(ctx context.Context, path string) (string, error)
	// Restart makes the service start the program at Binary.
	Restart func(ctx context.Context) error
	// Reachable says whether the control plane answers at all.
	Reachable func(ctx context.Context, address string) bool

	Window, Settle, OutageWindow, Poll time.Duration
	Logf                               func(format string, args ...any)
	// Notify, when set, hears that an upgrade began and how it ended.
	Notify func(Notice)
	// cut lets a test stop the guard as a power failure would, at each step.
	cut func(step string)
}

// Notice is one step of an upgrade: "begun", or the status of its Result.
type Notice struct {
	Status, From, To, Reason string
}

func (g *Guard) notify(n Notice) {
	if g.Notify != nil {
		g.Notify(n)
	}
}

func (g *Guard) logf(format string, args ...any) {
	if g.Logf != nil {
		g.Logf(format, args...)
	}
}

func orDefault(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}

// drop removes the request that the journal took over, and its build.
func (g *Guard) drop(taken Request) {
	var waiting Request
	if err := readDocument(g.Layout.RequestFile(), &waiting); err == nil && waiting == taken {
		_ = os.Remove(g.Layout.RequestFile())
		_ = os.Remove(g.Layout.Staged())
	}
}

// Run takes the waiting request, or resumes the journal, and returns when the
// machine runs either the new build, healthy, or the previous one.
func (g *Guard) Run(ctx context.Context) error {
	_ = os.Remove(g.trial()) // left by a power cut during the check of a build
	if err := os.MkdirAll(g.Layout.State(), 0o700); err != nil {
		return err
	}
	var j journal
	switch err := readDocument(g.Layout.journalFile(), &j); {
	case errors.Is(err, fs.ErrNotExist):
		return g.begin(ctx)
	case err != nil:
		return fmt.Errorf("upgrade guard: the journal cannot be read: %w", err)
	}
	g.logf("resuming the upgrade to %s at step %s", j.Request.Version, j.Phase)
	// The journal holds the request now. Left in the inbox, it would start the
	// same upgrade again as soon as this one is settled.
	g.drop(j.Request)
	if err := g.resume(ctx, &j); err != nil {
		return err
	}
	// An order that arrived meanwhile: not every service manager starts the
	// guard again for it.
	return g.begin(ctx)
}

// resume finishes the upgrade that the journal describes.
func (g *Guard) resume(ctx context.Context, j *journal) error {
	switch j.Phase {
	case phasePreparing, phaseInstalling:
		return g.install(ctx, j)
	case phaseWatching:
		// A package may have replaced the watched build while the guard
		// was down. Settle that order before restarting the replacement.
		// Waiting for the old version's heartbeats would block the inbox.
		if g.replaced(j) {
			return g.stepAside(ctx, j)
		}
		j.Starts++
		if j.Starts >= maxStarts {
			return g.rollBack(ctx, j, "the machine or the guard restarted repeatedly before the new build was healthy")
		}
		if err := g.save(j); err != nil {
			return err
		}
		if err := g.Restart(ctx); err != nil {
			return g.rollBack(ctx, j, "the service could not be started with the new build")
		}
		return g.watch(ctx, j)
	default:
		return g.rollBack(ctx, j, j.Reason)
	}
}

// begin checks a waiting request. Nothing it reads from the inbox is believed:
// the build is copied out of the agent's reach first and checked there.
func (g *Guard) begin(ctx context.Context) error {
	var req Request
	switch err := readDocument(g.Layout.RequestFile(), &req); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		_ = os.Remove(g.Layout.RequestFile())
		return fmt.Errorf("upgrade guard: unreadable request: %w", err)
	}
	defer func() {
		_ = os.Remove(g.Layout.RequestFile())
		_ = os.Remove(g.Layout.Staged())
	}()
	req.Version = strings.TrimSpace(req.Version)
	current, err := g.Version(ctx, g.Binary)
	if err != nil {
		return g.refuse(req, "", "the installed program does not report its version")
	}
	if !g.Consent.Allow {
		return g.refuse(req, current, "the machine's owner has not allowed upgrades")
	}
	if req.Version == current {
		return g.finish(Result{Status: ResultUpgraded, PreviousVersion: current}, req)
	}
	// A package or a person has put a release on this machine that is ahead of
	// the whole rollout since the order left: leave it.
	if req.Previous != "" && fleet.NewerThanRollout(current, req.Version, req.Previous) {
		return g.finish(Result{Status: ResultSuperseded, PreviousVersion: current,
			Reason: "this machine runs the newer release " + current}, req)
	}
	if !g.mayInstall(current, req.Version) {
		return g.refuse(req, current, "the build is not newer than the installed one and this machine never ran it")
	}
	digest, err := copyFile(g.Layout.Staged(), g.Layout.incoming(), 0o700)
	if err != nil {
		return g.refuse(req, current, "the staged build cannot be read")
	}
	keys, err := g.Consent.Keys()
	if err != nil {
		return g.refuse(req, current, "this machine trusts no release publisher")
	}
	if err := fleet.VerifyWithAnyKey(fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: digest, Signature: req.Signature}, req.Version, keys); err != nil {
		_ = os.Remove(g.Layout.incoming())
		return g.refuse(req, current, "the build does not carry the publisher's signature for this version and platform")
	}
	if reason := g.tryBuild(ctx, req.Version); reason != "" {
		_ = os.Remove(g.Layout.incoming())
		return g.refuse(req, current, reason)
	}
	// Keep the working build twice: one to put back, one to run the guard
	// from should the machine stop before this upgrade is settled. The second
	// lies once more beside the installed program, a folder that programs run
	// from, which the guard's own folder need not be.
	previous, err := copyFile(g.Binary, g.Layout.Previous(), 0o755)
	if err != nil {
		return g.refuse(req, current, "the installed program cannot be copied aside")
	}
	for _, keep := range []string{g.Layout.GuardCopy(), g.runnableGuardCopy()} {
		if _, err := copyFile(g.Binary, keep, 0o755); err != nil {
			return g.refuse(req, current, "the installed program cannot be copied aside")
		}
	}
	if err := g.remember(current); err != nil {
		return err
	}
	j := journal{Request: req, Phase: phasePreparing, PreviousVersion: current, PreviousSHA256: previous, NewSHA256: digest}
	if err := g.save(&j); err != nil {
		return err
	}
	g.notify(Notice{Status: "begun", From: current, To: req.Version})
	return g.install(ctx, &j)
}

// runnableGuardCopy is the guard's program where the installed one lies. The
// packages' guard script runs it while an upgrade is unsettled.
func (g *Guard) runnableGuardCopy() string {
	// Windows runs programs from the guard's own folder, and its task does.
	if runtime.GOOS == "windows" {
		return g.Layout.GuardCopy()
	}
	return filepath.Join(filepath.Dir(g.Binary), ".trstctl-agent-guard")
}

// trial is where a checked build is run once before it replaces anything:
// beside the installed program, a folder that programs can run from, which the
// guard's own folder need not be.
func (g *Guard) trial() string {
	return filepath.Join(filepath.Dir(g.Binary), ".trstctl-agent-check"+filepath.Ext(g.Binary))
}

// tryBuild asks the signed build which release it is. It returns why the build
// is not installed, or nothing.
func (g *Guard) tryBuild(ctx context.Context, want string) string {
	defer func() { _ = os.Remove(g.trial()) }()
	if _, err := copyFile(g.Layout.incoming(), g.trial(), 0o755); err != nil {
		return "the build cannot be copied beside the installed program"
	}
	said, err := g.Version(ctx, g.trial())
	if err != nil {
		return "the new build does not start on this machine: " + err.Error()
	}
	if said != want {
		return "the build calls itself " + said + ", not " + want
	}
	return ""
}

// replaced says that the installed program is neither the build from before nor
// the new one: a package or a person put another there during the upgrade.
func (g *Guard) replaced(j *journal) bool {
	have, err := digestFile(g.Binary)
	return err == nil && have != j.NewSHA256 && have != j.PreviousSHA256
}

// stepAside ends an upgrade that somebody else overtook, leaving their program.
func (g *Guard) stepAside(ctx context.Context, j *journal) error {
	g.logf("the installed program was replaced during the upgrade to %s: leaving it", j.Request.Version)
	if err := g.report(Result{Status: ResultSuperseded, PreviousVersion: j.PreviousVersion,
		Reason: "the installed program was replaced during the upgrade"}, j.Request); err != nil {
		return err
	}
	if err := g.Restart(ctx); err != nil {
		return fmt.Errorf("upgrade guard: the service did not start: %w", err)
	}
	return g.clear()
}

// mayInstall keeps a taken-over control plane or agent account from putting an
// old, flawed release on the machine: only newer builds, or ones that this
// machine already ran.
func (g *Guard) mayInstall(current, target string) bool {
	if order, ok := fleet.CompareVersions(target, current); ok && order > 0 {
		return true
	}
	var seen []string
	_ = readDocument(g.Layout.historyFile(), &seen)
	return slices.Contains(seen, target)
}

func (g *Guard) remember(version string) error {
	var seen []string
	_ = readDocument(g.Layout.historyFile(), &seen)
	if slices.Contains(seen, version) {
		return nil
	}
	seen = append(seen, version)
	if len(seen) > 64 {
		seen = seen[len(seen)-64:]
	}
	return writeDocument(g.Layout.historyFile(), 0o600, seen)
}

func (g *Guard) save(j *journal) error {
	err := writeDocument(g.Layout.journalFile(), 0o600, j)
	g.step(j.Phase)
	return err
}

func (g *Guard) step(name string) {
	if g.cut != nil {
		g.cut(name)
	}
}

func (g *Guard) install(ctx context.Context, j *journal) error {
	if g.replaced(j) {
		return g.stepAside(ctx, j)
	}
	j.Phase = phaseInstalling
	if err := g.save(j); err != nil {
		return err
	}
	if have, err := digestFile(g.Binary); err != nil || have != j.NewSHA256 {
		// Only the checked copy goes in, checked again after the interruption.
		if have, err := digestFile(g.Layout.incoming()); err != nil || have != j.NewSHA256 {
			return g.rollBack(ctx, j, "the checked build was lost before it was installed")
		}
		if _, err := copyFile(g.Layout.incoming(), g.Binary, 0o755); err != nil {
			return g.rollBack(ctx, j, "the new build could not be written")
		}
		g.step("swapped")
	}
	_ = os.Remove(g.Layout.healthFile())
	j.Phase = phaseWatching
	if err := g.save(j); err != nil {
		return err
	}
	if err := g.Restart(ctx); err != nil {
		return g.rollBack(ctx, j, "the service did not start with the new build")
	}
	return g.watch(ctx, j)
}

// beats is what the guard has seen of one process of the new build, timed by
// the guard itself: the times in a note come from a wall clock that may step.
type beats struct {
	first, latest time.Time
	written       time.Time
	interval      time.Duration
}

// watcher follows the health note. It keeps each process apart, because a
// second agent that shares the folder overwrites the note in turn.
type watcher struct {
	version string
	seen    map[int]*beats
}

// look reads the note and returns what is known of the process that wrote it.
func (w *watcher) look(l Layout, now time.Time) (beats, bool) {
	var h Health
	if err := readDocument(l.healthFile(), &h); err != nil || h.Version != w.version {
		return beats{}, false
	}
	b := w.seen[h.PID]
	if b == nil {
		if len(w.seen) >= maxProcesses {
			clear(w.seen)
		}
		b = &beats{first: now}
		w.seen[h.PID] = b
	}
	if !h.LastBeat.Equal(b.written) {
		b.latest, b.written = now, h.LastBeat
	}
	b.interval = time.Duration(h.IntervalSeconds) * time.Second
	return *b, true
}

// maxProcesses bounds what is remembered of a build that keeps restarting.
const maxProcesses = 64

// watch waits for the new build's heartbeats. Healthy is the whole definition:
// the new build started, read its identity, reached the control plane over its
// mutually authenticated channel and kept getting its heartbeats accepted for
// the settle time, in one process. A control plane that does not answer at all
// says nothing about the build, so the wait then goes on, up to the outage
// window.
func (g *Guard) watch(ctx context.Context, j *journal) error {
	window := orDefault(g.Window, DefaultWindow)
	settle := orDefault(g.Settle, DefaultSettle)
	start := time.Now()
	deadline := start.Add(window)
	outage := orDefault(g.OutageWindow, DefaultOutageWindow)
	ticker := time.NewTicker(orDefault(g.Poll, 2*time.Second))
	defer ticker.Stop()
	w := &watcher{version: j.Request.Version, seen: map[int]*beats{}}
	for {
		if b, ok := w.look(g.Layout, time.Now()); ok {
			if b.latest.Sub(b.first) >= settle {
				if err := g.remember(j.Request.Version); err != nil {
					return err
				}
				return g.finish(Result{Status: ResultUpgraded, PreviousVersion: j.PreviousVersion}, j.Request)
			}
			// A control plane that asks for heartbeats far apart needs a longer
			// look, from the first one on; the outage window still bounds it.
			enough := b.first.Add(settle + 2*b.interval)
			if enough.After(deadline) && enough.Before(start.Add(outage)) {
				deadline = enough
			}
		}
		if now := time.Now(); now.After(deadline) {
			if g.Reachable != nil && j.Request.ControlPlane != "" && now.Sub(start) < outage &&
				!g.Reachable(ctx, j.Request.ControlPlane) {
				deadline = now.Add(window)
				continue
			}
			return g.rollBack(ctx, j, "the new build did not keep a connection to the control plane in time")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (g *Guard) rollBack(ctx context.Context, j *journal, reason string) error {
	if g.replaced(j) {
		return g.stepAside(ctx, j)
	}
	j.Phase, j.Reason = phaseRollingBack, reason
	if err := g.save(j); err != nil {
		return err
	}
	g.logf("returning to %s: %s", j.PreviousVersion, reason)
	if have, err := digestFile(g.Binary); err != nil || have != j.PreviousSHA256 {
		if have, err := digestFile(g.Layout.Previous()); err != nil || have != j.PreviousSHA256 {
			return errors.New("upgrade guard: the previous build is damaged; install the agent package again")
		}
		if _, err := copyFile(g.Layout.Previous(), g.Binary, 0o755); err != nil {
			return fmt.Errorf("upgrade guard: put the previous build back: %w", err)
		}
		g.step("restored")
	}
	// Written before the restart, so that the previous build reports it with
	// its first heartbeat.
	if err := g.report(Result{Status: ResultRolledBack, PreviousVersion: j.PreviousVersion, Reason: reason}, j.Request); err != nil {
		return err
	}
	if err := g.Restart(ctx); err != nil {
		return fmt.Errorf("upgrade guard: the previous build is in place but the service did not start: %w", err)
	}
	return g.clear()
}

func (g *Guard) refuse(req Request, current, reason string) error {
	g.logf("refused %s: %s", req.Version, reason)
	return g.finish(Result{Status: ResultRefused, PreviousVersion: current, Reason: reason}, req)
}

func (g *Guard) report(r Result, req Request) error {
	r.CampaignID, r.Round, r.Version, r.At = req.CampaignID, req.Round, req.Version, time.Now().UTC()
	if err := os.MkdirAll(g.Layout.Outbox(), 0o755); err != nil { // #nosec G301 -- the agent reads the result (CWE-276)
		return err
	}
	if err := writeDocument(g.Layout.resultFile(), 0o644, r); err != nil {
		return err
	}
	g.notify(Notice{Status: r.Status, From: r.PreviousVersion, To: r.Version, Reason: r.Reason})
	return nil
}

func (g *Guard) finish(r Result, req Request) error {
	if err := g.report(r, req); err != nil {
		return err
	}
	return g.clear()
}

func (g *Guard) clear() error {
	// The journal goes first: without it, nothing resumes.
	if err := os.Remove(g.Layout.journalFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(g.Layout.incoming())
	_ = os.Remove(g.Layout.GuardCopy())
	_ = os.Remove(g.runnableGuardCopy())
	return syncDir(g.Layout.State())
}
