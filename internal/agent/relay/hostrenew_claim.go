// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
)

// JobLeaseMaintainer extends only the currently held job and attempt. A refusal
// means this agent must stop; it cannot recover authority by claiming anew.
type JobLeaseMaintainer interface {
	ExtendJobClaim(context.Context, int64, int) (time.Time, error)
}

// ErrJobClaimLost prevents installation after the server refuses the claim.
var ErrJobClaimLost = errors.New("relay: job claim is no longer held")

const hostRenewMaxDuration = 10 * time.Minute

type hostRenewClaim struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	ch     JobLeaseMaintainer
	job    Job
	mu     sync.Mutex // serializes extension RPCs and the confirmed expiry
	until  time.Time
	// Set only after installation and readback have finished. The terminal
	// report can retire the claim before its response reaches this agent.
	reporting atomic.Bool
}

func maintainHostRenewClaim(ctx context.Context, ch JobLeaseMaintainer, job Job) (*hostRenewClaim, error) {
	return maintainClaim(ctx, ch, job, hostRenewMaxDuration)
}

// maintainClaim keeps one job's claim for at most limit.
func maintainClaim(ctx context.Context, ch JobLeaseMaintainer, job Job, limit time.Duration) (*hostRenewClaim, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	g := &hostRenewClaim{ctx: ctx, cancel: cancel, done: make(chan struct{}), ch: ch, job: job}
	if err := g.confirm(); err != nil {
		// The claim came with a lease of its own. A control plane that is slow to answer
		// has not taken it back, so the work starts under that lease while it is asked again.
		until := job.LeaseUntil()
		if !retryableClaimTransport(err) || !until.After(time.Now()) {
			cancel()
			return nil, err
		}
		g.until = until
	}
	go g.maintain()
	return g, nil
}

func (g *hostRenewClaim) stop() {
	g.cancel()
	<-g.done
}

// confirm obtains fresh server authority, including before exporting the key.
// An extension never waits beyond the last confirmed lease's expiry.
func (g *hostRenewClaim) confirm() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	if !g.until.IsZero() && g.until.Before(deadline) {
		deadline = g.until
	}
	ctx, cancel := context.WithDeadline(g.ctx, deadline)
	defer cancel()
	until, err := g.ch.ExtendJobClaim(ctx, g.job.JobID, g.job.Attempt)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !until.After(time.Now()) {
		return ErrJobClaimLost
	}
	g.until = until
	return nil
}

func (g *hostRenewClaim) remaining() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return time.Until(g.until)
}

func (g *hostRenewClaim) maintain() {
	defer close(g.done)
	delay := g.remaining() / 3
	for {
		if delay <= 0 || !waitHostRenew(g.ctx, delay) {
			g.cancel()
			return
		}
		err := g.confirm()
		remaining := g.remaining()
		if remaining <= 0 || (err != nil && !retryableClaimTransport(err)) {
			if remaining > 0 && errors.Is(err, ErrJobClaimLost) && g.reporting.Load() {
				// The server checks the attempt again when accepting the report.
				// Let an in-flight acknowledgement arrive within the previously
				// confirmed lease. Caller cancellation still ends this wait.
				waitHostRenew(g.ctx, remaining)
			}
			g.cancel()
			return
		}
		delay = remaining / 3
		if err != nil && delay > time.Second {
			delay = time.Second
		}
	}
}

func retryableClaimTransport(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted:
		return true
	default:
		return errors.Is(err, context.DeadlineExceeded)
	}
}

// A maintained host claim can retry local contention before any issuer is
// called. External orders already in progress return to the durable job.
type csrRetryPolicy struct {
	maintained    bool
	admissionOnly bool
}

func (p csrRetryPolicy) delay(err error) (time.Duration, bool) {
	if !p.maintained {
		return 0, false
	}
	if p.admissionOnly {
		return transport.CSRAdmissionRetryDelay(err)
	}
	if delay, pending := transport.CSRPendingRetryDelay(err); pending {
		return delay, true
	}
	return time.Second, retryableClaimTransport(err)
}

func signHostCSR(ctx context.Context, signer CSRSigner, job Job, csr []byte, policy csrRetryPolicy) ([]byte, []byte, string, error) {
	return callJobSigner(ctx, policy, func(callCtx context.Context) ([]byte, []byte, string, error) {
		return signer.SignJobCSR(callCtx, job.JobID, job.Attempt, csr)
	})
}

// signHostCSRWithKeyAttestation is signHostCSR for a TPM-held key, with the
// TPM's attestation of it (TPM-O1).
func signHostCSRWithKeyAttestation(ctx context.Context, signer AttestedCSRSigner, job Job, csr, attestation []byte, policy csrRetryPolicy) ([]byte, []byte, string, error) {
	return callJobSigner(ctx, policy, func(callCtx context.Context) ([]byte, []byte, string, error) {
		return signer.SignJobCSRWithKeyAttestation(callCtx, job.JobID, job.Attempt, csr, attestation)
	})
}

// callJobSigner makes one signing call, and while the job's claim is
// maintained retries a pending answer or a transport failure until the call
// settles or the claim's context ends.
func callJobSigner(ctx context.Context, policy csrRetryPolicy, call func(context.Context) ([]byte, []byte, string, error)) ([]byte, []byte, string, error) {
	for {
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		cert, chain, fingerprint, err := call(callCtx)
		cancel()
		if err == nil || ctx.Err() != nil {
			return cert, chain, fingerprint, err
		}
		delay, retry := policy.delay(err)
		if !retry {
			return nil, nil, "", err
		}
		if !waitHostRenew(ctx, delay) {
			return nil, nil, "", ctx.Err()
		}
	}
}

func waitHostRenew(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
