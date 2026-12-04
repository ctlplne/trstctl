// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/events"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
)

// sweep.go is the periodic follow-on sweep (C0284). The cascade runs one follow-on
// pass when a directive commits and again after every job it delivers, and the
// issuance worker chases a directive after it records a credential. A credential
// recorded in a gap none of those cover (a zero-job directive, or one already
// terminal) would otherwise wait for nothing. The sweep re-runs GenerateFollowOn
// for every directive created within the longest a credential can live, so such a
// credential still gets its revocation job.

const (
	// DefaultFollowOnSweepInterval is how often the sweep runs.
	DefaultFollowOnSweepInterval = time.Minute
	// followOnSweepWindow is the longest an agent credential can be valid
	// (strictly under one hour). A directive older than this cannot have an
	// unrevoked credential issued before it still alive.
	followOnSweepWindow = delegation.SubHour
	// followOnSweepTenantLimit bounds the directives one tenant contributes to a
	// pass, so a tenant with a burst of revocations cannot crowd out the rest.
	followOnSweepTenantLimit = 50
	// followOnSweepPassLimit bounds the GenerateFollowOn calls in one pass.
	followOnSweepPassLimit = 500
)

// FollowOnSweeper is the supervised background worker that runs the periodic
// follow-on sweep. It satisfies the server's BackgroundWorker contract.
type FollowOnSweeper struct {
	store    *corestore.Store
	repo     *agidstore.Repo
	cascade  *revoke.Cascade
	interval time.Duration
	window   time.Duration
	now      func() time.Time
	logger   *slog.Logger
	// cursor rotates the first tenant of each pass so a pass cut short by the
	// pass limit resumes where it stopped, not always at the same tenants.
	cursor int
}

// NewFollowOnSweeper builds the sweep over the core store, event log and outbox
// table. A zero interval uses DefaultFollowOnSweepInterval.
func NewFollowOnSweeper(store *corestore.Store, log *events.Log, interval time.Duration, logger *slog.Logger) (*FollowOnSweeper, error) {
	if store == nil || log == nil {
		return nil, errors.New("agentid follow-on sweep: store and log are required")
	}
	if interval <= 0 {
		interval = DefaultFollowOnSweepInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	repo := agidstore.New(store)
	cascade, err := revoke.NewCascade(log, store, repo, coreorch.NewOutbox(store))
	if err != nil {
		return nil, fmt.Errorf("agentid follow-on sweep: new cascade: %w", err)
	}
	return &FollowOnSweeper{
		store: store, repo: repo, cascade: cascade,
		interval: interval, window: followOnSweepWindow,
		now: time.Now, logger: logger,
	}, nil
}

// Name identifies the worker to the supervisor.
func (w *FollowOnSweeper) Name() string { return "agentid.revocation-follow-on-sweep" }

// Run sweeps once at start and then on every interval until ctx ends. A failed
// pass is logged and retried on the next tick; it never stops the worker.
func (w *FollowOnSweeper) Run(ctx context.Context) error {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		if _, err := w.RunOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("agentid follow-on sweep pass failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// RunOnce performs one bounded pass and returns how many directives it chased.
func (w *FollowOnSweeper) RunOnce(ctx context.Context) (int, error) {
	tenants, err := w.store.ListTenants(ctx)
	if err != nil {
		return 0, fmt.Errorf("agentid follow-on sweep: list tenants: %w", err)
	}
	if len(tenants) == 0 {
		return 0, nil
	}
	since := w.now().Add(-w.window)
	start := w.cursor % len(tenants)
	chased := 0
	var firstErr error
	for i := 0; i < len(tenants) && chased < followOnSweepPassLimit; i++ {
		idx := (start + i) % len(tenants)
		tenantID := tenants[idx].TenantID
		limit := min(followOnSweepTenantLimit, followOnSweepPassLimit-chased)
		ids, err := w.repo.RecentRevocationDirectiveIDs(ctx, tenantID, since, limit)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return chased, ctx.Err()
			}
			chased++
			if _, err := w.cascade.GenerateFollowOn(ctx, tenantID, id); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("agentid follow-on sweep: tenant %s directive %s: %w", tenantID, id, err)
			}
		}
		// The next pass starts after the last tenant this pass reached.
		w.cursor = idx + 1
	}
	return chased, firstErr
}
