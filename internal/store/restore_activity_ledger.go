// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// The activity ledger after a crash.
//
// Every operation that could leave an effect of unknown outcome commits a start first
// (WithRestoreActivity) and settles it once the outcome is proven. A full restore and a
// change of a tenant's keys refuse while a start is open. An owner that dies, or loses
// its session, leaves its start open with nobody to settle it, so somebody else has to:
// the leader does, from evidence (server.RunActivityLedger).
//
// An owner holds a session lock named after its operation from the start's own commit to
// its settlement. PostgreSQL drops the lock with the session, so a start whose lock is
// free has no owner any more, whatever happened to it.

// activityOwnerLock is that lock for the operation in parameter %s.
const activityOwnerLock = `hashtextextended('restore-activity' || chr(31) || (%s)::text, 0)`

var (
	lockActivityOwnerSQL    = `SELECT pg_advisory_lock_shared(` + fmt.Sprintf(activityOwnerLock, "$1") + `)`
	releaseActivityOwnerSQL = `SELECT pg_advisory_unlock_shared(` + fmt.Sprintf(activityOwnerLock, "$1") + `)`
	// activityAbandoned is true for a row whose owner is gone. It keeps the lock until
	// the transaction ends, so two readers do not settle one start twice.
	activityAbandoned = `pg_try_advisory_xact_lock(` + fmt.Sprintf(activityOwnerLock, "operation_id") + `)`
)

// AbandonedActivity is an open start whose owner is gone.
type AbandonedActivity struct {
	OperationID, Kind, Lane, EventID string
	Age                              time.Duration
	// Superseded says that the same work has since run again, from start to
	// settlement, for the same tenant.
	Superseded bool
}

// AbandonedActivities lists a tenant's open starts that are older than minAge and have
// no owner, oldest first. The work of the deployment itself is under
// RestoreControlTenantID.
func (s *Store) AbandonedActivities(ctx context.Context, tenantID string, minAge time.Duration) ([]AbandonedActivity, error) {
	var out []AbandonedActivity
	err := s.tenantQuery(ctx, tenantID, `WITH open AS MATERIALIZED (
			SELECT * FROM trstctl_recovery.restore_activity_tokens
			 WHERE tenant_id=$1 AND phase='started' AND started_at < now() - $2::interval
			 ORDER BY started_at LIMIT 500)
		SELECT operation_id::text, activity_kind, lane, event_id, now() - started_at,
		       EXISTS (SELECT 1 FROM trstctl_recovery.restore_activity_tokens later
		                WHERE later.tenant_id=$1 AND later.phase='terminal' AND later.activity_kind=open.activity_kind
		                  AND later.lane=open.lane AND later.started_at > open.started_at)
		  FROM open WHERE `+activityAbandoned+` ORDER BY started_at`,
		[]any{tenantID, minAge}, func(rows pgx.Rows) error {
			for rows.Next() {
				var a AbandonedActivity
				if err := rows.Scan(&a.OperationID, &a.Kind, &a.Lane, &a.EventID, &a.Age, &a.Superseded); err != nil {
					return err
				}
				out = append(out, a)
			}
			return rows.Err()
		})
	if err != nil {
		return nil, fmt.Errorf("store: list abandoned activity: %w", err)
	}
	return out, nil
}

// SettleAbandonedActivities settles the named starts that still have no owner, after the
// caller has established what became of each.
func (s *Store) SettleAbandonedActivities(ctx context.Context, tenantID string, operationIDs []string) (settled int64, err error) {
	if len(operationIDs) == 0 {
		return 0, nil
	}
	err = s.WithTenantProjection(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, restoreAdmissionCommitKey); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE trstctl_recovery.restore_activity_tokens
			SET phase='terminal',terminal_at=now()
			WHERE tenant_id=$1 AND operation_id=ANY($2::uuid[]) AND phase='started' AND `+activityAbandoned, tenantID, operationIDs)
		settled = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: settle abandoned activity: %w", err)
	}
	return settled, nil
}

// PruneSettledActivities removes up to limit of a tenant's starts that were settled
// longer than keep ago. Nothing reads a settled start except to see that the work of an
// abandoned one ran again since (AbandonedActivity.Superseded).
func (s *Store) PruneSettledActivities(ctx context.Context, tenantID string, keep time.Duration, limit int) (removed int64, err error) {
	err = s.WithTenantProjection(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id IN (
				SELECT operation_id FROM trstctl_recovery.restore_activity_tokens
				 WHERE tenant_id=$1 AND phase='terminal' AND terminal_at < now() - $2::interval
				 LIMIT $3)`, tenantID, keep, limit)
		removed = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: prune settled activity: %w", err)
	}
	return removed, nil
}
