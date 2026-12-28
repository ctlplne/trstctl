// SPDX-License-Identifier: BUSL-1.1

package orchestrator

// The narrow command surface that code attached by an edition uses to record
// facts and queue work the way Core's own commands do.

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// TenantCommand runs step in one tenant transaction under the admission that
// every served command takes.
func (o *Orchestrator) TenantCommand(ctx context.Context, tenantID string, step func(context.Context, pgx.Tx) error) error {
	return o.withTenantCommand(ctx, tenantID, step)
}

// AppendTx appends an event and projects it in the command's transaction.
func (o *Orchestrator) AppendTx(ctx context.Context, tx pgx.Tx, event events.Event) (events.Event, error) {
	appended, err := o.log.Append(ctx, event)
	if err != nil {
		return events.Event{}, err
	}
	if err := o.proj.ApplyTx(ctx, tx, appended); err != nil {
		return events.Event{}, err
	}
	return appended, nil
}

// Recorded reports whether the event with this ID is already in the log.
func (o *Orchestrator) Recorded(ctx context.Context, eventID string) (bool, error) {
	_, found, err := o.log.EventByID(ctx, eventID)
	return found, err
}

// HasOutbox reports whether this orchestrator can queue external effects.
func (o *Orchestrator) HasOutbox() bool { return o != nil && o.outbox != nil }

// EnqueueTx queues an external effect once, in the command's transaction.
func (o *Orchestrator) EnqueueTx(ctx context.Context, tx pgx.Tx, entry Entry) (bool, error) {
	if o.outbox == nil {
		return false, errors.New("orchestrator: the outbox is unavailable")
	}
	return o.outbox.EnqueueIfAbsent(ctx, tx, entry)
}

// Store is the read model this orchestrator writes through projections.
func (o *Orchestrator) Store() *store.Store { return o.store }

// RegisterTenantCommand runs one tenant registration with the caller's payload,
// with the same ordering, retry binding and projection as RegisterTenant.
func (o *Orchestrator) RegisterTenantCommand(ctx context.Context, command TenantRegistrationCommand) (events.Event, error) {
	if o == nil || o.log == nil || o.store == nil || o.proj == nil || o.durableIdem == nil {
		return events.Event{}, errors.New("orchestrator: tenant registration is not configured")
	}
	return ExecuteTenantRegistration(ctx, o.log, o.store, o.proj, o.durableIdem, command)
}
