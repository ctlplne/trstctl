// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// MemberChangeHook runs inside the transaction that records a change to a
// tenant member, before the projection applies it, so that what it queues is
// committed with the change or not at all (AN-6). change is "upsert" or
// "offboard". Licensed directory writeback attaches one; without it nothing is
// queued.
type MemberChangeHook func(ctx context.Context, tx pgx.Tx, outbox *Outbox, event events.Event, subject, change string) error

// OnMemberChange attaches a hook. Set at composition, before any member command
// runs.
func (o *Orchestrator) OnMemberChange(hook MemberChangeHook) {
	if o != nil && hook != nil {
		o.memberChangeHooks = append(o.memberChangeHooks, hook)
	}
}

func (o *Orchestrator) memberChangedTx(ctx context.Context, tx pgx.Tx, event events.Event, subject, change string) error {
	if o.outbox == nil {
		return nil
	}
	for _, hook := range o.memberChangeHooks {
		if err := hook(ctx, tx, o.outbox, event, subject, change); err != nil {
			return err
		}
	}
	return nil
}
