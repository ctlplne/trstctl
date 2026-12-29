// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// OutboxAttempt is the operator-visible state of one exact external command.
// A delivered row says the dispatcher finished its call; it does not prove
// relying-party enforcement or a fresh signed CRL/OCSP publication.
type OutboxAttempt struct {
	ID            int64      `json:"id"`
	Destination   string     `json:"destination"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error,omitempty"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
}

// GetOutboxAttemptByKey returns one tenant-scoped, destination-bound command.
// Duplicate rows are an integrity failure: choosing the newest would hide an
// ambiguous external effect from an incident commander.
func (s *Store) GetOutboxAttemptByKey(ctx context.Context, tenantID, destination, key string) (OutboxAttempt, error) {
	var out OutboxAttempt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,destination,status,attempts,COALESCE(last_error,''),delivered_at,next_attempt_at
			FROM outbox WHERE tenant_id=$1 AND destination=$2 AND idempotency_key=$3
			ORDER BY id LIMIT 2`, tenantID, destination, key)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return pgx.ErrNoRows
		}
		if err := rows.Scan(&out.ID, &out.Destination, &out.Status, &out.Attempts,
			&out.LastError, &out.DeliveredAt, &out.NextAttemptAt); err != nil {
			return err
		}
		if rows.Next() {
			return fmt.Errorf("store: duplicate exact outbox commands for tenant/destination/key")
		}
		return rows.Err()
	})
	return out, err
}

// The closed delivery classes of a static rotation whose target could not be
// reached, refused the sign-in or refused the change, or whose review waits. They name where the
// attempt stopped; text of the target never becomes one.
const (
	StaticRotationClassUnreachable   = "static_rotation_target_unreachable"
	StaticRotationClassRefusedSignIn = "static_rotation_target_refused_sign_in"
	StaticRotationClassUntrusted     = "static_rotation_target_certificate_untrusted"
	StaticRotationClassRefusedChange = "static_rotation_target_refused_change"
	// StaticRotationClassAwaitingApproval says that the review of the
	// command's change to the secret waits for a second person.
	StaticRotationClassAwaitingApproval = "static_rotation_awaiting_approval"
	staticRotationClassPrefix           = "static_rotation_"
)

// StaticRotationCauseOfClass returns the public cause (target_unreachable,
// target_refused_sign_in, target_refused_change, awaiting_approval) of a stored delivery class,
// or "" for any other class.
func StaticRotationCauseOfClass(class string) string {
	switch class {
	case StaticRotationClassUnreachable, StaticRotationClassUntrusted, StaticRotationClassRefusedSignIn, StaticRotationClassRefusedChange, StaticRotationClassAwaitingApproval:
		return class[len(staticRotationClassPrefix):]
	}
	return ""
}
