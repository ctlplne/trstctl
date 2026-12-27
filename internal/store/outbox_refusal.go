// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// OutboxRefusal is what the receiver of one queued command answered when it last refused it.
type OutboxRefusal struct {
	// Count is how often the command was refused or did not reach its receiver.
	Count int
	// Reason is the receiver's own reason, cleaned by the caller that recorded it.
	Reason string
	// NextAttemptAt is when the command is tried next; nil when it is not tried again.
	NextAttemptAt *time.Time
}

// OutboxRefusalByID reads the refusal of one of the tenant's queued commands. A command that
// was never refused, or whose row is gone, has none.
func (s *Store) OutboxRefusalByID(ctx context.Context, tenantID string, id int64) (OutboxRefusal, error) {
	return s.outboxRefusal(ctx, tenantID, `id = $2`, id)
}

// OutboxRefusalByKey is OutboxRefusalByID for a command known by its idempotency key.
func (s *Store) OutboxRefusalByKey(ctx context.Context, tenantID, key string) (OutboxRefusal, error) {
	return s.outboxRefusal(ctx, tenantID, `idempotency_key = $2`, key)
}

func (s *Store) outboxRefusal(ctx context.Context, tenantID, where string, arg any) (OutboxRefusal, error) {
	var out OutboxRefusal
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var next time.Time
		var status string
		err := tx.QueryRow(ctx, `SELECT refusals, refusal_reason, next_attempt_at, status FROM outbox
			WHERE tenant_id = $1 AND `+where+` ORDER BY id DESC LIMIT 1`, tenantID, arg).Scan(&out.Count, &out.Reason, &next, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if out.Reason != "" && (status == "pending" || status == "processing") {
			next = next.UTC()
			out.NextAttemptAt = &next
		}
		return nil
	})
	return out, err
}

// EnqueueNoticeOnce queues one notification under key. A row with that key, delivered or
// not, keeps a second one from being queued.
func (s *Store) EnqueueNoticeOnce(ctx context.Context, tenantID, destination, key string, payload []byte) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
			 SELECT $1, $2, $3, $4
			  WHERE NOT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND destination = $2 AND idempotency_key = $4)`,
			tenantID, destination, payload, key)
		return err
	})
}
