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

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"trstctl.com/trstctl/internal/unixsock"
)

// ExitKind classifies why the signer child stopped from the supervisor's point
// of view. It is control-plane diagnostic state only; it does not cross the AN-4
// signer RPC boundary.
type ExitKind string

const (
	ExitUnexpected       ExitKind = "unexpected"
	ExitStartFailure     ExitKind = "start_failure"
	ExitReadinessFailure ExitKind = "readiness_failure"
	// ExitUnresponsive is a child that kept running but stopped answering, so
	// the supervisor ended it.
	ExitUnresponsive ExitKind = "unresponsive"
)

// How the supervisor tells a hung child from a busy one. Health is not behind
// the signer's work limit and needs no key or HSM, so a child that misses every
// check for a whole minute is not signing anything either. Signing requests are
// journaled, so a request the child was holding is asked again, not lost.
const (
	livenessInterval  = 5 * time.Second
	livenessTimeout   = 5 * time.Second
	unresponsiveAfter = time.Minute
)

// childStartsWithin is how long a start waits for a signer process that runs and does not
// answer yet. On a busy machine or a slow disk a first start needs far more than ten seconds,
// and a start that gives up then has to be repeated by hand. A process that exits ends the
// wait at once.
const childStartsWithin = 2 * time.Minute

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

	child := watchChild(cmd)
	client, err := dialSocket(socketPath)
	if err == nil {
		err = child.waitReady(ctx, client)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		<-child.exited
		return nil, nil, err
	}

	stop := func() {
		_ = client.Close()
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-child.exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
	return client, stop, nil
}

// signerChild is a started signer process and the news of its exit.
type signerChild struct {
	cmd    *exec.Cmd
	exited chan struct{}
	err    error // what the exit was; read it only after exited is closed
}

func watchChild(cmd *exec.Cmd) *signerChild {
	child := &signerChild{cmd: cmd, exited: make(chan struct{})}
	go func() {
		child.err = cmd.Wait()
		close(child.exited)
	}()
	return child
}

// waitReady waits until the child answers through client. A child that exits first, for a
// setting it refuses or a file it cannot open, is reported as that and not as a slow one.
func (child *signerChild) waitReady(ctx context.Context, client *Client) error {
	starting, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-child.exited:
			stop()
		case <-starting.Done():
		}
	}()
	_, err := waitReady(starting, client, childStartsWithin)
	if err == nil || ctx.Err() != nil {
		return err
	}
	select {
	case <-child.exited:
		how := "exit status 0"
		if child.err != nil {
			how = child.err.Error()
		}
		return fmt.Errorf("the signer stopped before it was ready: %s", how)
	default:
		return err
	}
}

// Supervisor keeps the signer child process running: it launches
// cmd/trstctl-signer, ends a child that stops answering, and relaunches one that
// exits with capped exponential backoff until its context is canceled. The control plane signs
// only through the current child (AN-4); when the child is down, Client returns
// nil and signing operations fail closed.
//
// One Client serves for the supervisor's whole life and its connection follows
// the running child, so a key bound before a restart signs through the child
// after it, and the admission hook and authorization providers installed on the
// Client stay installed. Whether the key itself survives is the signer's
// business: a signer with a key store reopens it, one without starts empty.
type Supervisor struct {
	client *Client

	mu       sync.RWMutex
	pid      int // the healthy child's process ID; 0 while none is attached
	lastExit ExitSummary

	restarts atomic.Uint64 // cumulative relaunches after the first healthy start (SF.3 telemetry)

	livenessInterval  time.Duration
	unresponsiveAfter time.Duration

	cancel context.CancelFunc
	done   chan struct{}
}

// Supervise starts the signer child and supervises it. It blocks until the first
// launch is healthy (returning a connected Supervisor) or that first launch
// fails (returning an error) — so a bad binary fails fast rather than looping.
func Supervise(ctx context.Context, binaryPath, socketPath string, extraArgs ...string) (*Supervisor, error) {
	return supervise(ctx, livenessInterval, unresponsiveAfter, binaryPath, socketPath, extraArgs...)
}

func supervise(ctx context.Context, checkEvery, hungAfter time.Duration, binaryPath, socketPath string, extraArgs ...string) (*Supervisor, error) {
	sctx, cancel := context.WithCancel(ctx)
	s := &Supervisor{client: newClient(), cancel: cancel, done: make(chan struct{}),
		livenessInterval: checkEvery, unresponsiveAfter: hungAfter}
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

// Client returns the signer client, or nil while no child is healthy (e.g.
// mid-restart). Callers must treat nil as "signer unavailable" and fail closed.
// A client obtained earlier stays valid: its calls fail while the signer is down
// and work again once it is back.
func (s *Supervisor) Client() *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pid == 0 {
		return nil
	}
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

// attach routes the client to the child with this process ID.
func (s *Supervisor) attach(conn *grpc.ClientConn, pid int) {
	_ = s.client.attach(conn)
	s.mu.Lock()
	s.pid = pid
	s.mu.Unlock()
}

// detach records that no child is healthy and closes the last one's connection.
func (s *Supervisor) detach() {
	s.mu.Lock()
	s.pid = 0
	s.mu.Unlock()
	_ = s.client.attach(nil)
}

// SetAdmission binds the client, for this child and every later one, to the
// control plane's configured signing bulkhead.
func (s *Supervisor) SetAdmission(admit func(call func() error) error) { s.client.SetAdmission(admit) }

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

		child := watchChild(cmd)
		conn, err := s.readyConn(ctx, socketPath, child)
		if err != nil {
			_ = cmd.Process.Kill()
			<-child.exited
			if first {
				ready <- err
				return
			}
			s.recordLastExit(ExitReadinessFailure, err)
			s.backoffSleep(ctx, &backoff, maxBackoff)
			continue
		}

		s.attach(conn, cmd.Process.Pid)
		if first {
			ready <- nil
			first = false
		}
		backoff = 100 * time.Millisecond // healthy run resets backoff

		// Block until the child exits (killed, crashed, hung and ended, or
		// stopped on cancel).
		exitKind, waitErr := s.waitForExit(ctx, child, conn)
		s.detach()
		if ctx.Err() != nil {
			return
		}
		s.recordLastExit(exitKind, waitErr)
		s.backoffSleep(ctx, &backoff, maxBackoff)
	}
}

// readyConn connects to the child just started and returns that connection once
// the child answers on it and the socket is provably the child's own.
func (s *Supervisor) readyConn(ctx context.Context, socketPath string, child *signerChild) (*grpc.ClientConn, error) {
	conn, err := s.client.newConn("unix://"+socketPath, insecure.NewCredentials())
	if err != nil {
		return nil, fmt.Errorf("dial signer: %w", err)
	}
	probe := newClient()
	_ = probe.attach(conn)
	if err := child.waitReady(context.WithValue(ctx, readinessProbe{}, true), probe); err != nil {
		return nil, err
	}
	err = checkSocketOwner(socketPath)
	if err == nil {
		err = checkSocketPeerPID(socketPath, child.cmd.Process.Pid)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// waitForExit blocks until the child exits, ending it first if it stops
// answering. A hung process never exits on its own, and until it does nothing
// can be signed.
func (s *Supervisor) waitForExit(ctx context.Context, child *signerChild, conn *grpc.ClientConn) (ExitKind, error) {
	watch, stop := context.WithCancel(ctx)
	unresponsive := make(chan bool, 1)
	go func() { unresponsive <- s.endUnresponsive(watch, child.cmd.Process, conn) }()
	<-child.exited
	stop()
	if <-unresponsive {
		return ExitUnresponsive, fmt.Errorf("the signer stopped answering for %s and was ended", s.unresponsiveAfter)
	}
	return ExitUnexpected, child.err
}

// endUnresponsive checks the child until ctx is canceled and kills it once it
// has missed every check for unresponsiveAfter. It reports whether it did.
func (s *Supervisor) endUnresponsive(ctx context.Context, child *os.Process, conn *grpc.ClientConn) bool {
	probe := newClient()
	_ = probe.attach(conn)
	lastAnswer := time.Now()
	ticker := time.NewTicker(s.livenessInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
		check, cancel := context.WithTimeout(context.WithValue(ctx, readinessProbe{}, true), livenessTimeout)
		answered := probe.Healthy(check)
		cancel()
		switch {
		case ctx.Err() != nil:
			return false
		case answered:
			lastAnswer = time.Now()
		case time.Since(lastAnswer) >= s.unresponsiveAfter:
			return child.Kill() == nil
		}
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
	client, err := dialSocket(socketPath)
	if err != nil {
		return nil, err
	}
	return waitReady(ctx, client, timeout)
}

func dialSocket(socketPath string) (*Client, error) {
	if err := unixsock.CheckPath("signer.socket", socketPath); err != nil {
		return nil, err
	}
	return Dial(socketPath)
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
