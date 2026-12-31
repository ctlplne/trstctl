// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Which commits wait for the disk.
//
// PostgreSQL writes one log, in order. A commit that waits for it to reach the disk
// (and the synchronous standbys), as every commit does by default, makes every commit
// before it durable too, on whatever session that was. After a crash the database is
// therefore an exact prefix of its commits. So inside a command only the commits that
// something outside PostgreSQL is about to depend on have to wait: the start recorded
// before an event is published, the attempt retained before a receiver is called, the
// template kept before a signature is asked for, the result recorded before the caller
// is told. Those always wait. The commits between them may leave their wait to the
// next one of those: either both are on the disk, or nothing outside ever learned of
// the earlier one, which is the crash the command already recovers from.
//
// The activity ledger decides for itself which of its writes wait
// (restoreTokenWrite.leavesFlush).
//
// A command says that it is such a command, and which of its records waits last, with
// LeaveFlushToCompletion or LeaveFlushToDelivery. Only the commits named here honor
// it: the command's own claim and nested results (ExecTenant), and the transaction
// that projects an event it published (WithTenantEvent, WithTenantEventProjection),
// which the event log can rebuild. Everything else under the same context waits.

type commitFlushContextKey struct{}

type commitFlush uint8

const (
	flushAtCompletion commitFlush = iota + 1
	flushAtDelivery
)

// leaveFlushSQL lets the transaction it runs in commit without waiting for the disk.
const leaveFlushSQL = `SET LOCAL synchronous_commit TO off`

// LeaveFlushToCompletion marks the work of a command whose idempotency result is
// recorded, by a commit that waits, before the caller learns the outcome. The command
// must reach nothing outside PostgreSQL before its first event.
func LeaveFlushToCompletion(ctx context.Context) context.Context {
	return context.WithValue(ctx, commitFlushContextKey{}, flushAtCompletion)
}

// LeaveFlushToDelivery marks the work of an outbox delivery: the row's own outcome is
// recorded after everything the handler did, by a commit that waits, and until then the
// attempt that was retained before the handler ran is what a recovery finds.
func LeaveFlushToDelivery(ctx context.Context) context.Context {
	return context.WithValue(ctx, commitFlushContextKey{}, flushAtDelivery)
}

// FlushHere returns the context for a commit that waits whatever ctx says.
func FlushHere(ctx context.Context) context.Context {
	if !leavesFlush(ctx) {
		return ctx
	}
	return context.WithValue(ctx, commitFlushContextKey{}, commitFlush(0))
}

// FlushCompletion returns the context for recording an idempotent command's result: it
// waits unless the command is one step of a delivery, whose own record waits after it.
func FlushCompletion(ctx context.Context) context.Context {
	if flush, _ := ctx.Value(commitFlushContextKey{}).(commitFlush); flush == flushAtDelivery {
		return ctx
	}
	return FlushHere(ctx)
}

func leavesFlush(ctx context.Context) bool {
	flush, _ := ctx.Value(commitFlushContextKey{}).(commitFlush)
	return flush != 0
}

// eventProjectionTxContextKey marks the transaction opened for an event.
// It does not propagate to the work inside that transaction.
type eventProjectionTxContextKey struct{}

// leavesTxFlush reports whether the tenant transaction being opened with ctx projects
// an event for a command that flushes later.
func leavesTxFlush(ctx context.Context) bool {
	return ctx.Value(eventProjectionTxContextKey{}) != nil && leavesFlush(ctx)
}

// WithTenantEventProjection is WithTenantProjection for the transaction that stages and
// publishes one event outside any producer's transaction.
func (s *Store) WithTenantEventProjection(ctx context.Context, tenantID string, fn func(pgx.Tx) error) error {
	return s.WithTenantProjection(context.WithValue(ctx, eventProjectionTxContextKey{}, eventTxOfPublication), tenantID, fn)
}

// WithTenantEventReplay binds one event's owner in a normal tenant
// transaction. Shared replay can take the commit lock, verify its grant
// and install the marker together with BEGIN. Keep the RLS role and a
// synchronous commit even when the caller is inside a delivery.
func (s *Store) WithTenantEventReplay(ctx context.Context, tenantID string, mode KeyStateAdmissionMode, fn func(context.Context, pgx.Tx) error) error {
	open := ctx
	if mode == KeyStateShared {
		open = context.WithValue(FlushHere(ctx), eventProjectionTxContextKey{}, eventTxOfReplay)
	}
	return s.WithTenant(open, tenantID, func(tx pgx.Tx) error {
		owned, err := s.BindKeyStateOwnerTx(ctx, tx, tenantID, mode)
		if err != nil {
			return err
		}
		return fn(owned, tx)
	})
}

// lossySettings names what is turned off in PostgreSQL although "a commit that waits"
// depends on it, for the sessions this pool opens.
func lossySettings(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	//trstctl:system-query — before any tenant is known, read three settings from PostgreSQL's own system view.
	rows, err := pool.Query(ctx, `SELECT name FROM pg_settings
		WHERE name IN ('fsync','full_page_writes','synchronous_commit') AND setting='off' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
