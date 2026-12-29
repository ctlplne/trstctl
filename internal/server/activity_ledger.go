// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/store"
)

const (
	activityLedgerInterval = time.Minute
	// abandonedActivityAge keeps the ledger away from an operation whose owner is just
	// starting or settling it.
	abandonedActivityAge = 30 * time.Second
	// unpublishedEventAge is longer than any request or delivery step may take between
	// the start of an event's publication and the publication.
	unpublishedEventAge = 5 * time.Minute
	// settledActivityKept is how long a settled operation stays in the ledger, to show
	// that the work of an abandoned one has run again.
	settledActivityKept    = time.Hour
	settledActivityBatch   = 10000
	settledActivityBatches = 20
)

// eventRetention is what the ledger asks of the event log.
type eventRetention interface {
	LastSequence(context.Context) (uint64, error)
	EventRetained(context.Context, string) (bool, error)
}

// activityLedger settles the operations that a stopped control plane left open, once
// there is proof of what became of them, and removes settled ones that nobody reads.
// Until an abandoned operation is settled, its tenant's keys cannot be migrated or
// rotated and a full restore into this database is refused.
type activityLedger struct {
	store *store.Store
	log   eventRetention
	// firstSeen is the head of the event log when an operation was first found
	// abandoned: nothing its owner did can be past it.
	firstSeen map[string]uint64
	passes    int
}

// RunActivityLedger keeps the activity ledger until ctx is canceled. It runs on the
// leader.
func (s *Server) RunActivityLedger(ctx context.Context) {
	if s.store == nil || s.log == nil {
		return
	}
	ledger := &activityLedger{store: s.store, log: s.log}
	ticker := time.NewTicker(activityLedgerInterval)
	defer ticker.Stop()
	for {
		settled, err := ledger.pass(ctx)
		if err != nil && ctx.Err() == nil {
			s.logger.Warn("the activity ledger pass failed; the next one repeats it", slog.String("error", err.Error()))
		}
		for work, count := range settled {
			s.logger.Info("settled operations that a stopped control plane had left open",
				slog.String("work", work), slog.Int("operations", count))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pass settles what can be settled now, tenant by tenant, and returns how much of
// which work that was.
func (l *activityLedger) pass(ctx context.Context) (map[string]int, error) {
	head, err := l.log.LastSequence(ctx)
	if err != nil {
		return nil, err
	}
	applied, err := l.store.ProjectionCheckpoint(ctx)
	if err != nil {
		return nil, err
	}
	registered, err := l.store.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	tenants := []string{store.RestoreControlTenantID}
	for _, tenant := range registered {
		tenants = append(tenants, tenant.TenantID)
	}
	prune := l.passes%10 == 0
	l.passes++
	settled, open := map[string]int{}, map[string]uint64{}
	var failures error
	for _, tenantID := range tenants {
		if err := l.settleTenant(ctx, tenantID, head, applied, settled, open); err != nil {
			failures = errors.Join(failures, err)
		}
		if ctx.Err() != nil {
			return settled, errors.Join(failures, context.Cause(ctx))
		}
		for batch := 0; prune && batch < settledActivityBatches; batch++ {
			removed, err := l.store.PruneSettledActivities(ctx, tenantID, settledActivityKept, settledActivityBatch)
			if err != nil {
				failures = errors.Join(failures, err)
			}
			if err != nil || removed < settledActivityBatch {
				break
			}
		}
	}
	l.firstSeen = open
	return settled, failures
}

func (l *activityLedger) settleTenant(ctx context.Context, tenantID string, head, applied uint64, settled map[string]int, open map[string]uint64) error {
	abandoned, err := l.store.AbandonedActivities(ctx, tenantID, abandonedActivityAge)
	if err != nil || len(abandoned) == 0 {
		return err
	}
	var failures error
	var operations []string
	work := map[string]int{}
	for _, activity := range abandoned {
		seen, known := l.firstSeen[activity.OperationID]
		if !known {
			seen = head
		}
		done, err := l.finished(ctx, activity, seen, head, applied)
		failures = errors.Join(failures, err)
		if !done {
			open[activity.OperationID] = seen
			continue
		}
		operations = append(operations, activity.OperationID)
		work[activity.Kind+"/"+activity.Lane]++
	}
	if len(operations) == 0 {
		return failures
	}
	if _, err := l.store.SettleAbandonedActivities(ctx, tenantID, operations); err != nil {
		return errors.Join(failures, err)
	}
	for name, count := range work {
		settled[name] += count
	}
	return failures
}

// finished reports whether an abandoned operation can have no further effect and none
// that is not accounted for. seen is the log's head when it was first found abandoned.
func (l *activityLedger) finished(ctx context.Context, activity store.AbandonedActivity, seen, head, applied uint64) (bool, error) {
	switch activity.Kind {
	case "ingress":
		retained, err := l.log.EventRetained(ctx, activity.EventID)
		if err != nil || retained {
			return err == nil, err
		}
		return neverPublished(activity, seen, head), nil
	case "projection":
		if activity.Lane != "command-apply" {
			// A stopped projection is done by whoever carries the read model past the
			// events it was at: the next catch-up, or the tail.
			return applied >= seen, nil
		}
		retained, err := l.log.EventRetained(ctx, activity.EventID)
		if err != nil || retained {
			return false, err // the projection of the retained event settles it
		}
		return neverPublished(activity, seen, head), nil
	case "worker":
		return applied >= seen, nil
	case "backup":
		return true, nil // it only read
	case "build":
		// A stopped server has nothing left running, and what it did part way has a
		// start of its own. A stopped start-up is finished by the next one.
		return activity.Lane == "server-lifetime" || activity.Superseded, nil
	case "maintenance":
		// The next step of a deployment key rotation continues from the progress that
		// the stopped one recorded with its work.
		return activity.Lane == "deployment-kek-step" || activity.Superseded, nil
	default:
		return activity.Superseded, nil
	}
}

// neverPublished says that an event which is not in the log cannot arrive any more. Its
// producer is gone, and a publication names the head its producer saw, so the broker
// refuses it once the log has moved on.
func neverPublished(activity store.AbandonedActivity, seen, head uint64) bool {
	return activity.Age > unpublishedEventAge && head > seen
}
