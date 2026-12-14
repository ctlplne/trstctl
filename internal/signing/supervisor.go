// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ExitKind classifies why the signer child stopped from the supervisor's point
// of view. It is control-plane diagnostic state only; it does not cross the AN-4
// signer RPC boundary.
type ExitKind string

const (
	ExitUnexpected       ExitKind = "unexpected"
	ExitStartFailure     ExitKind = "start_failure"
	ExitReadinessFailure ExitKind = "readiness_failure"
)

// ExitSummary is the narrow diagnostic surface operators can inspect when the
// supervisor restarts the signer. Summary is sanitized before storage so process
// output cannot inject multiline log-like text into status renderers.
type ExitSummary struct {
	Kind    ExitKind
	Summary string
	At      time.Time
}

// Empty reports whether no signer child exit has been recorded.
func (e ExitSummary) Empty() bool { return e.Kind == "" }

// StartChild launches the signer binary as a child process listening on
// socketPath (single-node mode), waits until it is healthy, and returns a
// connected Client plus a stop function. extraArgs pass production hardening
// flags such as --auth-secret. This is the control-plane side of the AN-4
// process boundary: the signer runs as its own process, reached only over the
// UDS.
func StartChild(ctx context.Context, binaryPath, socketPath string, extraArgs ...string) (*Client, func(), error) {
	cmd := exec.Command(binaryPath, append([]string{"--socket", socketPath}, extraArgs...)...) // #nosec G204 -- spawns the repo's own signer binary; AN-4 child-process mode (CWE-78)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := startSignerChild(cmd); err != nil {
		return nil, nil, fmt.Errorf("start signer: %w", err)
	}

	client, err := dialReady(ctx, socketPath, 10*time.Second)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, nil, err
	}

	stop := func() {
		_ = client.Close()
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
	return client, stop, nil
}

// Supervisor keeps the signer child process running: it launches
// cmd/trstctl-signer, and if the child exits it relaunches it with capped
// exponential backoff until its context is canceled. The control plane signs
// only through the current child (AN-4); when the child is down, Client returns
// nil and signing operations fail closed.
//
// Keys live in the signer's memory and do NOT survive a restart — recovery means
// the process is back and serving, not that prior keys are restored.
type Supervisor struct {
	mu       sync.RWMutex
	client   *Client
	pid      int
	lastExit ExitSummary

	restarts atomic.Uint64 // cumulative relaunches after the first healthy start (SF.3 telemetry)
	// admission is copied to each replacement Client so a signer restart cannot
	// silently bypass the control plane's configured signing bulkhead.
	admission atomic.Value // admissionHook

	cancel context.CancelFunc
	done   chan struct{}
}

// Supervise starts the signer child and supervises it. It blocks until the first
// launch is healthy (returning a connected Supervisor) or that first launch
// fails (returning an error) — so a bad binary fails fast rather than looping.
func Supervise(ctx context.Context, binaryPath, socketPath string, extraArgs ...string) (*Supervisor, error) {
	sctx, cancel := context.WithCancel(ctx)
	s := &Supervisor{cancel: cancel, done: make(chan struct{})}
	ready := make(chan error, 1)
	go s.run(sctx, binaryPath, socketPath, ready, extraArgs)
	select {
	case err := <-ready:
		if err != nil {
			cancel()
			<-s.done
			return nil, err
		}
		return s, nil
	case <-sctx.Done():
		cancel()
		<-s.done
		return nil, sctx.Err()
	}
}

// Client returns the current connected signer client, or nil while no child is
// healthy (e.g. mid-restart). Callers must treat nil as "signer unavailable" and
// fail closed.
func (s *Supervisor) Client() *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

// Pid returns the current child process id, or 0 when no child is running.
func (s *Supervisor) Pid() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pid
}

// Restarts returns the cumulative number of times the signer child has been
// relaunched after the first healthy start. The control plane samples this for
// the trstctl_signer_restarts_total metric (SF.3).
func (s *Supervisor) Restarts() uint64 { return s.restarts.Load() }

// LastExit returns the most recent non-graceful signer child stop observed by
// the supervisor. Intentional Close/context cancellation remains quiet.
func (s *Supervisor) LastExit() ExitSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastExit
}

// Close stops supervision and the child, and waits for the loop to exit.
func (s *Supervisor) Close() {
	s.cancel()
	<-s.done
}

func (s *Supervisor) set(c *Client, pid int) {
	if c != nil {
		hook, _ := s.admission.Load().(admissionHook)
		c.SetAdmission(hook.admit)
	}
	s.mu.Lock()
	old := s.client
	s.client = c
	s.pid = pid
	s.mu.Unlock()
	if old != nil && old != c {
		_ = old.Close()
	}
}

// SetAdmission binds both the current connection and every post-restart
// replacement to the same control-plane admission hook.
func (s *Supervisor) SetAdmission(admit func(call func() error) error) {
	s.admission.Store(admissionHook{admit: admit})
	s.mu.RLock()
	client := s.client
	s.mu.RUnlock()
	if client != nil {
		client.SetAdmission(admit)
	}
}

func (s *Supervisor) recordLastExit(kind ExitKind, err error) {
	summary := "process exited cleanly"
	if err != nil {
		summary = err.Error()
	}
	s.mu.Lock()
	s.lastExit = ExitSummary{
		Kind:    kind,
		Summary: sanitizeExitSummary(summary),
		At:      time.Now().UTC(),
	}
	s.mu.Unlock()
}

func sanitizeExitSummary(summary string) string {
	const maxExitSummaryLen = 240
	summary = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, summary)
	summary = strings.Join(strings.Fields(summary), " ")
	if summary == "" {
		return "unknown"
	}
	if len(summary) <= maxExitSummaryLen {
		return summary
	}
	return strings.TrimSpace(summary[:maxExitSummaryLen])
}

func (s *Supervisor) run(ctx context.Context, binaryPath, socketPath string, ready chan<- error, extraArgs []string) {
	defer close(s.done)
	const maxBackoff = 5 * time.Second
	backoff := 100 * time.Millisecond
	first := true

	for ctx.Err() == nil {
		// A stale socket from a dead child would block the new child's listen.
		if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
			// C0121: a leftover we cannot remove is not ours; do not launch onto it.
			err = fmt.Errorf("remove stale signer socket: %w", err)
			if first {
				ready <- err
				return
			}
			s.recordLastExit(ExitStartFailure, err)
			s.backoffSleep(ctx, &backoff, maxBackoff)
			continue
		}

		// Every (re)launch after the first healthy start is a restart.
		if !first {
			s.restarts.Add(1)
		}

		// CommandContext so canceling the supervisor terminates the child; a
		// graceful SIGINT with a kill fallback after WaitDelay.
		cmd := exec.CommandContext(ctx, binaryPath, append([]string{"--socket", socketPath}, extraArgs...)...) // #nosec G204 -- spawns the repo's own signer binary; AN-4 child-process mode (CWE-78)
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err := startSignerChild(cmd); err != nil {
			if first {
				ready <- fmt.Errorf("start signer: %w", err)
				return
			}
			s.recordLastExit(ExitStartFailure, fmt.Errorf("start signer: %w", err))
			s.backoffSleep(ctx, &backoff, maxBackoff)
			continue
		}

		client, err := dialReady(ctx, socketPath, 10*time.Second)
		if err == nil {
			oerr := checkSocketOwner(socketPath)
			if oerr == nil {
				oerr = checkSocketPeerPID(socketPath, cmd.Process.Pid)
			}
			if oerr != nil {
				_ = client.Close()
				err = oerr
			}
		}
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if first {
				ready <- err
				return
			}
			s.recordLastExit(ExitReadinessFailure, err)
			s.backoffSleep(ctx, &backoff, maxBackoff)
			continue
		}

		s.set(client, cmd.Process.Pid)
		if first {
			ready <- nil
			first = false
		}
		backoff = 100 * time.Millisecond // healthy run resets backoff

		// Block until the child exits (killed, crashed, or stopped on cancel).
		waitErr := cmd.Wait()
		s.set(nil, 0)
		if ctx.Err() != nil {
			return
		}
		s.recordLastExit(ExitUnexpected, waitErr)
		s.backoffSleep(ctx, &backoff, maxBackoff)
	}
}

func (s *Supervisor) backoffSleep(ctx context.Context, backoff *time.Duration, max time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(*backoff):
	}
	if *backoff < max {
		*backoff *= 2
	}
}

// dialReady connects over the UDS and retries Health until the signer is serving
// or the timeout passes.
func dialReady(ctx context.Context, socketPath string, timeout time.Duration) (*Client, error) {
	client, err := Dial(socketPath)
	if err != nil {
		return nil, err
	}
	return waitReady(ctx, client, timeout)
}

// waitReady retries Health on an already-connected client until the signer is
// serving or the timeout passes; on failure it closes the connection so the
// caller fails closed. It is shared by the UDS (dialReady) and mTLS
// (DialReadyMTLS) attach paths so both have identical readiness semantics.
func waitReady(ctx context.Context, client *Client, timeout time.Duration) (*Client, error) {
	deadline := time.Now().Add(timeout)
	for {
		hctx, cancel := context.WithTimeout(ctx, time.Second)
		ok := client.Healthy(hctx)
		cancel()
		if ok {
			return client, nil
		}
		if time.Now().After(deadline) {
			_ = client.Close()
			return nil, fmt.Errorf("signer not ready within %s", timeout)
		}
		select {
		case <-ctx.Done():
			_ = client.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// checkSocketOwner confirms the socket the supervisor is about to trust is a
// Unix socket owned by this process's uid (C0121), so a listener planted by
// another local user is never accepted as the signer.
func checkSocketOwner(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("inspect signer socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("signer socket %s is not a Unix socket", socketPath)
	}
	if uid, ok := fileOwnerUID(info); ok && int(uid) != os.Geteuid() {
		return fmt.Errorf("signer socket %s is owned by uid %d, not %d; refusing to trust it", socketPath, uid, os.Geteuid())
	}
	return nil
}

// checkSocketPeerPID confirms, where the platform reports peer credentials, that
// the listener behind the socket was created by the child just started and not
// by another process that got there first (C0121).
func checkSocketPeerPID(socketPath string, wantPID int) error {
	if !peerCredentialsSupported() {
		return nil
	}
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return fmt.Errorf("inspect signer socket peer: %w", err)
	}
	defer func() { _ = conn.Close() }()
	pid, ok := peerPID(conn)
	if !ok {
		return errors.New("inspect signer socket peer: peer credentials unavailable")
	}
	if pid != wantPID {
		return fmt.Errorf("signer socket %s is served by pid %d, not the signer child %d; refusing to trust it", socketPath, pid, wantPID)
	}
	return nil
}

// startSignerChild keeps an empty pipe open for the lifetime of this process.
// The OS closes its writer even on abrupt parent exit. Cmd.Wait releases the
// writer when the child exits first, including on a failed readiness check.
func startSignerChild(cmd *exec.Cmd) error {
	cmd.Args = append(cmd.Args, "--parent-stdin")
	if _, err := cmd.StdinPipe(); err != nil {
		return fmt.Errorf("signer parent pipe: %w", err)
	}
	return cmd.Start()
}
