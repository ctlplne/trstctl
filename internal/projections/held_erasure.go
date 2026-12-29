// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/events"
)

// An erasure that the database refuses must not stop the read model of the whole
// installation. The customer is closed while it is being offboarded, and nothing
// of that customer follows the erasure in the log, so it can be applied later:
// it waits under the customer's id, the other events go on, and the tail tries
// it again. Every other kind of event keeps its order: a data problem there
// quarantines the customer, and an unknown failure stops the replay.

type erasureStepError struct {
	step string
	err  error
}

func (e *erasureStepError) Error() string { return e.err.Error() }
func (e *erasureStepError) Unwrap() error { return e.err }

type heldErasure struct {
	event events.Event
	cause error
}

// erasureCanWait reports whether PostgreSQL refused this erasure itself. A lost
// connection, a canceled context, a shortage or a failed safety check of ours is
// not a refusal and keeps the old behavior.
func erasureCanWait(ctx context.Context, e events.Event, cause error) bool {
	if ctx.Err() != nil || e.Type != EventTenantOffboarded || e.ID == "" || e.Sequence == 0 {
		return false
	}
	if _, err := uuid.Parse(e.TenantID); err != nil {
		return false
	}
	var refused *pgconn.PgError
	if !errors.As(cause, &refused) || len(refused.Code) < 2 {
		return false
	}
	switch refused.Code[:2] {
	case "08", "40", "53", "57", "58":
		return false
	}
	return true
}

// holdFailedErasure applies e, unless it is an erasure that already waits. An
// erasure that PostgreSQL refuses starts to wait instead of failing the replay.
func (p *Projector) holdFailedErasure(ctx context.Context, e events.Event, apply func() error) error {
	if e.Type == EventTenantOffboarded {
		held, found, err := p.store.TenantErasureHeld(ctx, e.TenantID)
		if err != nil {
			return err
		}
		if found && held.EventID == e.ID {
			return nil
		}
	}
	err := apply()
	if err == nil || !erasureCanWait(ctx, e, err) {
		return err
	}
	return p.recordHeldErasure(ctx, e, err)
}

func (p *Projector) recordHeldErasure(ctx context.Context, e events.Event, cause error) error {
	step := "core records"
	var failed *erasureStepError
	if errors.As(cause, &failed) {
		step = failed.step
	}
	if err := p.store.HoldTenantErasure(ctx, e.TenantID, e.ID, e.Sequence, step); err != nil {
		return errors.Join(cause, err)
	}
	slog.WarnContext(ctx, "a customer erasure waits and is tried again; other customers are not affected",
		slog.String("tenant_id", e.TenantID), slog.Uint64("sequence", e.Sequence),
		slog.String("step", step), slog.String("error", cause.Error()))
	return nil
}
