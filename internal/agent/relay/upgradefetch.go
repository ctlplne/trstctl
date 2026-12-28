// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"net/http"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// UpgradeFetch runs the download of a build beside the agent's other jobs, one
// at a time. A download can take an hour on a bad line, and a maintenance
// window can be days away; the agent goes on renewing its certificate and
// doing its other work meanwhile. It belongs to the agent and not to one
// connection: a renewal reconnects under the download.
type UpgradeFetch struct {
	ctx context.Context

	mu      sync.Mutex
	link    JobLeaseMaintainer // of the connection that is open now
	current *pendingFetch
	wg      sync.WaitGroup
}

type pendingFetch struct {
	done chan struct{}
	run  *fetching // set before done is closed
}

type fetching struct {
	order  upgradeOrder
	staged string
	err    error
	// release ends the claim on the order; the run keeps it until then.
	release func()
}

// NewUpgradeFetch returns the runner; ctx ends the download when the agent
// stops.
func NewUpgradeFetch(ctx context.Context) *UpgradeFetch { return &UpgradeFetch{ctx: ctx} }

// Connect names the connection that claims are extended on, until the returned
// function is called.
func (f *UpgradeFetch) Connect(link JobLeaseMaintainer) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.link = link
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.link = nil
	}
}

// ExtendJobClaim keeps the order's claim alive over whichever connection is
// open. Between two connections it answers that the control plane cannot be
// reached, which the claim waits out.
func (f *UpgradeFetch) ExtendJobClaim(ctx context.Context, jobID int64, attempt int) (time.Time, error) {
	f.mu.Lock()
	link := f.link
	f.mu.Unlock()
	between := status.Error(codes.Unavailable, "the agent is reconnecting")
	if link == nil {
		return time.Time{}, between
	}
	until, err := link.ExtendJobClaim(ctx, jobID, attempt)
	if status.Code(err) == codes.Canceled && ctx.Err() == nil {
		return time.Time{}, between // the connection closed under the call
	}
	return until, err
}

// Wait returns when no download is running any more. Call it after ctx ended.
func (f *UpgradeFetch) Wait() { f.wg.Wait() }

// busy says that an order is being fetched or waits to be handed over.
func (f *UpgradeFetch) busy() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.current != nil
}

func (f *UpgradeFetch) start(su *SelfUpgrade, client *http.Client, order upgradeOrder) {
	pending := &pendingFetch{done: make(chan struct{})}
	f.mu.Lock()
	f.current = pending
	f.mu.Unlock()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		defer close(pending.done)
		pending.run = su.fetchWhileClaimed(f.ctx, f, client, order)
	}()
}

// finished returns the order whose download has ended, if one has. It stays
// until settled.
func (f *UpgradeFetch) finished() *fetching {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.current == nil {
		return nil
	}
	select {
	case <-f.current.done:
		return f.current.run
	default:
		return nil
	}
}

// settled ends the claim of a finished order and forgets it.
func (f *UpgradeFetch) settled(run *fetching) {
	run.release()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.current = nil
}

// claimBesideFetch hands a finished download to the upgrade guard, or claims
// kinds; while a download runs it asks for no further upgrade. handed reports
// that the guard now replaces this program, so nothing more is claimed.
func claimBesideFetch(ctx context.Context, ch Channel, su *SelfUpgrade, kinds []string, limit, leaseSeconds int) (jobs []Job, handed bool, err error) {
	if su != nil && su.Fetch != nil {
		if recoverer, ok := ch.(pendingReportRecoverer); ok {
			// A report that still waits is sent first: the agent keeps one.
			if err := recoverer.RecoverPendingReport(ctx); err != nil {
				return nil, false, err
			}
		}
		if run := su.Fetch.finished(); run != nil && ctx.Err() == nil {
			handed, later := su.handOver(ctx, ch, run)
			if !later {
				su.Fetch.settled(run)
			}
			if handed {
				return nil, true, nil
			}
		}
		if su.Fetch.busy() {
			kinds = withoutKind(kinds, KindAgentUpgrade)
		}
	}
	jobs, err = ch.ClaimJobs(ctx, kinds, limit, leaseSeconds)
	return jobs, false, err
}

type pendingReportRecoverer interface {
	RecoverPendingReport(context.Context) error
}

func withoutKind(kinds []string, drop string) []string {
	out := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		if kind != drop {
			out = append(out, kind)
		}
	}
	return out
}
