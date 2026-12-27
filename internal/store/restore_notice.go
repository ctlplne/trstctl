// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// RestoreNotice tells an organization's administrators that the deployment was
// restored from a backup: what happened after CutAt is undone.
type RestoreNotice struct {
	CutAt          time.Time
	RestoredAt     time.Time
	AcknowledgedAt *time.Time
	AcknowledgedBy string
}

// OpenRestoreNoticesTx leaves one open notice for every organization when a restore ends. The same
// backup on the same deployment has the same operation, so restoring it again opens the notice
// again: what happened since the first time is undone as well.
func (s *Store) OpenRestoreNoticesTx(ctx context.Context, tx pgx.Tx, operationID string, cutAt time.Time) error {
	//trstctl:system-query — cross-tenant by design: a finished restore leaves one notice for every organization, created by the owner while row security is off.
	_, err := tx.Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		SELECT tenant_id, $1::uuid, $2 FROM tenants WHERE tenant_id <> $3::uuid
		ON CONFLICT (tenant_id, operation_id) DO UPDATE
		   SET cut_at = EXCLUDED.cut_at, restored_at = EXCLUDED.restored_at,
		       logged_at = NULL, acknowledged_at = NULL, acknowledged_by = ''`, operationID, cutAt.UTC(), RestoreControlTenantID)
	return err
}

// LatestRestoreNotice returns the newest restore notice of the tenant, or nil
// when the deployment was never restored.
func (s *Store) LatestRestoreNotice(ctx context.Context, tenantID string) (*RestoreNotice, error) {
	var notice *RestoreNotice
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var n RestoreNotice
		err := tx.QueryRow(ctx, `SELECT cut_at, restored_at, acknowledged_at, acknowledged_by
			FROM trstctl_recovery.restore_notices
			WHERE tenant_id = $1
			ORDER BY restored_at DESC LIMIT 1`, tenantID).Scan(&n.CutAt, &n.RestoredAt, &n.AcknowledgedAt, &n.AcknowledgedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		notice = &n
		return nil
	})
	return notice, err
}

// AcknowledgeRestoreNoticesTx records that an administrator checked what a restore undid.
// It closes the open notices up to that restore. The notice of a later restore stays open
// when the event of an earlier confirmation is replayed.
func (s *Store) AcknowledgeRestoreNoticesTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, cutAt, at time.Time) error {
	if subject == "" {
		subject = "unknown"
	}
	_, err := tx.Exec(ctx, `UPDATE trstctl_recovery.restore_notices
		SET acknowledged_at = $4, acknowledged_by = $2
		WHERE tenant_id = $1 AND acknowledged_at IS NULL AND cut_at <= $3`, tenantID, subject, cutAt.UTC(), at.UTC())
	return err
}

// RestoredOrganization is an organization whose restore notice no start has handled yet.
type RestoredOrganization struct {
	TenantID   string
	CutAt      time.Time
	RestoredAt time.Time
}

// UnloggedRestores lists the organizations that the first start after a restore still has
// to tell.
func (s *Store) UnloggedRestores(ctx context.Context) ([]RestoredOrganization, error) {
	//trstctl:system-query — cross-tenant by design: the first start after a restore writes one audit record into every organization.
	rows, err := s.SystemPool().Query(ctx, `SELECT tenant_id::text, cut_at, restored_at
		FROM trstctl_recovery.restore_notices WHERE logged_at IS NULL ORDER BY tenant_id, restored_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[RestoredOrganization])
}

// RestoreNoticeToLog returns the newest restore notice that no start has put
// in the log yet, and marks every such notice as logged, so that exactly one
// start says it.
func (s *Store) RestoreNoticeToLog(ctx context.Context) (*RestoreNotice, error) {
	tx, err := s.SystemPool().Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var n RestoreNotice
	var count int
	//trstctl:system-query — cross-tenant by design: the first start after a restore logs one deployment-wide warning, and only the newest cut and restore times leave PostgreSQL.
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(max(cut_at), now()), COALESCE(max(restored_at), now())
		FROM trstctl_recovery.restore_notices WHERE logged_at IS NULL`).Scan(&count, &n.CutAt, &n.RestoredAt); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, nil
	}
	//trstctl:system-query — cross-tenant by design: marks every unlogged restore notice as logged by this start.
	if _, err := tx.Exec(ctx, `UPDATE trstctl_recovery.restore_notices SET logged_at = now() WHERE logged_at IS NULL`); err != nil {
		return nil, err
	}
	return &n, tx.Commit(ctx)
}
