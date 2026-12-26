// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/events"
)

// extensionFold is one pass of the attached projections over retained history.
type extensionFold struct {
	quarantine *tenantPoisonQuarantine
	plans      []*retainedLifecycleQuarantinePlan
}

func (f extensionFold) skips(ctx context.Context, e events.Event) (bool, error) {
	for _, plan := range f.plans {
		if plan.contains(e) {
			return true, nil
		}
	}
	return f.quarantine.skipForExtensions(ctx, e)
}

// rebuildEventProjectionsThrough brings the attached projections up to
// replayHead. It runs while the control plane serves requests, so a reader sees
// the old rows or the new ones and never an emptied view:
//
//   - a process that already folded the history applies only the newer events on
//     top of what it has, as the live tail does;
//   - the first fold replaces the views in one transaction, and a fold that
//     fails or is canceled leaves them as they were.
func (p *Projector) rebuildEventProjectionsThrough(
	ctx context.Context,
	log *events.Log,
	replayHead uint64,
	quarantine *tenantPoisonQuarantine,
	plans ...*retainedLifecycleQuarantinePlan,
) error {
	if len(p.eventProjections) == 0 {
		return nil
	}
	p.extensionRebuildMu.Lock()
	defer p.extensionRebuildMu.Unlock()
	quarantine.remember = extensionReplayRecheck
	defer func() { quarantine.remember = 0 }()
	fold := extensionFold{quarantine: quarantine, plans: plans}
	var err error
	if folded := p.extensionsFoldedThrough.Load(); folded > 0 && folded <= replayHead {
		err = p.foldNewerExtensionEvents(ctx, log, folded, replayHead, fold)
	} else {
		err = p.replaceExtensionViews(ctx, log, replayHead, fold)
	}
	if err == nil {
		p.extensionsFoldedThrough.Store(replayHead)
	}
	return err
}

func (p *Projector) foldNewerExtensionEvents(ctx context.Context, log *events.Log, folded, head uint64, fold extensionFold) error {
	if folded == head {
		return nil
	}
	return replayProjectionThrough(ctx, log, folded+1, head, func(e events.Event) error {
		if skip, err := fold.skips(ctx, e); err != nil || skip {
			return err
		}
		if isTenantLifecycleEventType(e.Type) {
			return p.holdFailedErasure(ctx, e, func() error {
				return fold.quarantine.apply(ctx, e, func() error {
					return p.replayRetainedTenantLifecycleEventProjections(ctx, e)
				})
			})
		}
		for _, proj := range p.eventProjections {
			if proj == nil {
				continue
			}
			if watermarked, ok := proj.(WatermarkedEventProjection); ok && e.Sequence != 0 && e.Sequence <= watermarked.ReplayWatermark() {
				continue
			}
			if err := proj.Apply(ctx, e); err != nil {
				return fold.quarantine.finishApply(ctx, e,
					fmt.Errorf("projections: replay extension %s seq %d: %w", proj.Name(), e.Sequence, err))
			}
		}
		return nil
	})
}

// replaceExtensionViews clears and refolds every attached projection. The stored
// views change in one transaction. An in-memory projection cannot join it; it is
// reset here only by a process that has not folded the history yet.
func (p *Projector) replaceExtensionViews(ctx context.Context, log *events.Log, head uint64, fold extensionFold) error {
	for _, proj := range p.eventProjections {
		if _, stored := proj.(TransactionalEventProjection); proj == nil || stored {
			continue
		}
		if err := proj.Reset(ctx); err != nil {
			return fmt.Errorf("projections: reset extension %s: %w", proj.Name(), err)
		}
	}
	var held []heldErasure
	err := p.store.ReplaceProjectionViews(ctx, func(tx pgx.Tx) error {
		held = held[:0]
		for _, proj := range p.eventProjections {
			if stored, ok := proj.(TransactionalEventProjection); ok {
				if err := stored.ResetTx(ctx, tx); err != nil {
					return fmt.Errorf("projections: transactionally reset extension %s: %w", proj.Name(), err)
				}
			}
		}
		if head == 0 {
			return nil
		}
		return replayProjectionThrough(ctx, log, 0, head, func(e events.Event) error {
			if skip, err := fold.skips(ctx, e); err != nil || skip {
				return err
			}
			err := p.foldExtensionEventTx(ctx, tx, e)
			if err == nil {
				return nil
			}
			if erasureCanWait(ctx, e, err) {
				held = append(held, heldErasure{event: e, cause: err})
				return nil
			}
			return fold.quarantine.finishApply(ctx, e, err)
		})
	})
	if err != nil {
		return err
	}
	for _, waiting := range held {
		if err := p.recordHeldErasure(ctx, waiting.event, waiting.cause); err != nil {
			return err
		}
	}
	return nil
}

// foldExtensionEventTx applies one event inside a savepoint, so a refused row
// does not abort the replacement for everybody else.
func (p *Projector) foldExtensionEventTx(ctx context.Context, tx pgx.Tx, e events.Event) (err error) {
	point := &eventPoint{Tx: tx, scope: func(ctx context.Context, opened pgx.Tx) error {
		if _, err := uuid.Parse(e.TenantID); err != nil {
			return nil
		}
		return p.store.SetTenantGUCTx(ctx, opened, e.TenantID)
	}}
	defer func() { err = point.end(ctx, err) }()
	if isTenantLifecycleEventType(e.Type) {
		for _, proj := range p.eventProjections {
			lifecycle, ok := proj.(TransactionalTenantLifecycleProjection)
			if !ok {
				continue
			}
			if err := lifecycle.ReplayTenantLifecycleTx(ctx, point, e); err != nil {
				return &erasureStepError{step: proj.Name(), err: fmt.Errorf("projections: replay tenant lifecycle extension %s seq %d: %w", proj.Name(), e.Sequence, err)}
			}
		}
		return nil
	}
	for _, proj := range p.eventProjections {
		if proj == nil {
			continue
		}
		var applyErr error
		if stored, ok := proj.(TransactionalEventProjection); ok {
			applyErr = stored.ApplyTx(ctx, point, e)
		} else {
			applyErr = proj.Apply(ctx, e)
		}
		if applyErr != nil {
			return fmt.Errorf("projections: replay extension %s seq %d: %w", proj.Name(), e.Sequence, applyErr)
		}
	}
	return nil
}

// eventPoint is the savepoint of one event. It opens with the first statement: most events
// concern no attached projection, and a start that folds a long history must not pay three
// round trips for each of them.
type eventPoint struct {
	pgx.Tx
	scope  func(context.Context, pgx.Tx) error
	opened pgx.Tx
	failed error
}

func (p *eventPoint) open(ctx context.Context) (pgx.Tx, error) {
	if p.opened != nil || p.failed != nil {
		return p.opened, p.failed
	}
	opened, err := p.Tx.Begin(ctx)
	if err != nil {
		p.failed = err
		return nil, err
	}
	p.opened = opened
	if p.failed = p.scope(ctx, opened); p.failed != nil {
		return nil, p.failed
	}
	return opened, nil
}

// end keeps or drops what the event did; cause is why it failed, if it did.
func (p *eventPoint) end(ctx context.Context, cause error) error {
	if cause == nil {
		cause = p.failed
	}
	switch {
	case p.opened == nil:
		return cause
	case cause != nil:
		return errors.Join(cause, p.opened.Rollback(ctx))
	}
	return p.opened.Commit(ctx)
}

func (p *eventPoint) Begin(ctx context.Context) (pgx.Tx, error) {
	opened, err := p.open(ctx)
	if err != nil {
		return nil, err
	}
	return opened.Begin(ctx)
}

func (p *eventPoint) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	opened, err := p.open(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return opened.Exec(ctx, sql, args...)
}

func (p *eventPoint) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	opened, err := p.open(ctx)
	if err != nil {
		return nil, err
	}
	return opened.Query(ctx, sql, args...)
}

func (p *eventPoint) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	opened, err := p.open(ctx)
	if err != nil {
		return unopenedRow{err}
	}
	return opened.QueryRow(ctx, sql, args...)
}

func (p *eventPoint) SendBatch(ctx context.Context, batch *pgx.Batch) pgx.BatchResults {
	opened, err := p.open(ctx)
	if err != nil {
		return unopenedBatch{unopenedRow{err}}
	}
	return opened.SendBatch(ctx, batch)
}

func (p *eventPoint) CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, rows pgx.CopyFromSource) (int64, error) {
	opened, err := p.open(ctx)
	if err != nil {
		return 0, err
	}
	return opened.CopyFrom(ctx, table, columns, rows)
}

var errEventPointOwned = errors.New("projections: the fold ends the savepoint of an event, not its projection")

func (p *eventPoint) Commit(context.Context) error   { return errEventPointOwned }
func (p *eventPoint) Rollback(context.Context) error { return errEventPointOwned }

// unopenedRow and unopenedBatch answer for a savepoint that could not be opened.
type unopenedRow struct{ err error }

func (r unopenedRow) Scan(...any) error { return r.err }

type unopenedBatch struct{ unopenedRow }

func (b unopenedBatch) Exec() (pgconn.CommandTag, error) { return pgconn.CommandTag{}, b.err }
func (b unopenedBatch) Query() (pgx.Rows, error)         { return nil, b.err }
func (b unopenedBatch) QueryRow() pgx.Row                { return b.unopenedRow }
func (b unopenedBatch) Close() error                     { return b.err }
