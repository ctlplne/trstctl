// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// PAMRecordingHold is one legal hold on one recording: a case's (CaseID), a
// person's (Subject), or the older one that has neither.
type PAMRecordingHold struct {
	TenantID  string
	SessionID string
	CaseID    string
	Subject   string
	Reason    string
	PlacedBy  string
	PlacedAt  time.Time
}

// ListPAMRecordingHolds lists the holds that keep a recording, the oldest first.
func (s *Store) ListPAMRecordingHolds(ctx context.Context, tenantID, sessionID string) (out []PAMRecordingHold, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, session_id::text, case_id, subject, reason, placed_by, placed_at
			FROM pam_recording_holds WHERE tenant_id = $1 AND session_id = $2 ORDER BY placed_at, case_id, subject`, tenantID, sessionID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[PAMRecordingHold])
		return err
	})
	return out, err
}

// ApplyPAMRecordingHoldAddedTx projects pam.session.recording_hold_added.
func (s *Store) ApplyPAMRecordingHoldAddedTx(ctx context.Context, tx pgx.Tx, h PAMRecordingHold) error {
	_, err := tx.Exec(ctx, `INSERT INTO pam_recording_holds (tenant_id, session_id, case_id, subject, reason, placed_by, placed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id, session_id, case_id, subject)
		DO UPDATE SET reason = EXCLUDED.reason, placed_by = EXCLUDED.placed_by, placed_at = EXCLUDED.placed_at`,
		h.TenantID, h.SessionID, h.CaseID, h.Subject, h.Reason, h.PlacedBy, h.PlacedAt)
	return err
}

// ApplyPAMRecordingHoldRemovedTx projects pam.session.recording_hold_removed.
func (s *Store) ApplyPAMRecordingHoldRemovedTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID, caseID, subject string) error {
	_, err := tx.Exec(ctx, `DELETE FROM pam_recording_holds WHERE tenant_id = $1 AND session_id = $2 AND case_id = $3 AND subject = $4`,
		tenantID, sessionID, caseID, subject)
	return err
}
