// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// BreakglassOfflineReceipt is a reconciled emergency certificate of a disconnected signer.
type BreakglassOfflineReceipt struct {
	RequestID, Subject, Reason, Requester, Fingerprint string
	// Serial is empty for a certificate that an earlier release recorded.
	Serial string
	// RevocationRequestedAt is when a person asked for it to be revoked, by whom and why.
	RevocationRequestedAt                 *time.Time
	RevocationRequestedBy, RevocationNote string
	// RequesterNamed says that the pinned policy of the emergency CA named the requester.
	RequesterNamed     bool
	Approvals          []string
	IssuedAt, NotAfter time.Time
}

// ApplyBreakglassOfflineReceiptTx projects a reconciled emergency certificate. A replay adds
// nothing.
func (s *Store) ApplyBreakglassOfflineReceiptTx(ctx context.Context, tx pgx.Tx, tenantID string, r BreakglassOfflineReceipt, sequence uint64) error {
	if sequence == 0 || sequence > math.MaxInt64 {
		return fmt.Errorf("store: break-glass event sequence %d is out of range", sequence)
	}
	_, err := tx.Exec(ctx, `INSERT INTO breakglass_offline_receipts
		(tenant_id, request_id, subject, reason, requester, requester_named, approvals, fingerprint, issued_at, not_after, event_sequence, serial)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (tenant_id, request_id) DO NOTHING`,
		tenantID, r.RequestID, r.Subject, r.Reason, r.Requester, r.RequesterNamed, append([]string{}, r.Approvals...), r.Fingerprint,
		r.IssuedAt.UTC(), r.NotAfter.UTC(), int64(sequence), r.Serial) // #nosec G115 -- bounded above (CWE-190)
	return err
}

// ApplyBreakglassOfflineRevocationRequestTx records who asked the custodians to revoke a
// certificate. The first request stands.
func (s *Store) ApplyBreakglassOfflineRevocationRequestTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, by, note string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE breakglass_offline_receipts
		   SET revocation_requested_at = $3, revocation_requested_by = $4, revocation_note = $5
		 WHERE tenant_id = $1 AND request_id = $2 AND revocation_requested_at IS NULL`, tenantID, requestID, at.UTC(), by, note)
	return err
}

const breakglassOfflineColumns = `request_id, subject, reason, requester, requester_named, approvals, fingerprint, issued_at, not_after,
	serial, revocation_requested_at, revocation_requested_by, revocation_note`

func scanBreakglassOfflineReceipt(row pgx.CollectableRow) (BreakglassOfflineReceipt, error) {
	var r BreakglassOfflineReceipt
	return r, row.Scan(&r.RequestID, &r.Subject, &r.Reason, &r.Requester, &r.RequesterNamed, &r.Approvals, &r.Fingerprint,
		&r.IssuedAt, &r.NotAfter, &r.Serial, &r.RevocationRequestedAt, &r.RevocationRequestedBy, &r.RevocationNote)
}

// ListBreakglassOfflineReceipts returns the reconciled emergency certificates, newest first.
func (s *Store) ListBreakglassOfflineReceipts(ctx context.Context, tenantID string, limit int) ([]BreakglassOfflineReceipt, error) {
	var out []BreakglassOfflineReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+breakglassOfflineColumns+`
			  FROM breakglass_offline_receipts WHERE tenant_id = $1 ORDER BY issued_at DESC, request_id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanBreakglassOfflineReceipt)
		return err
	})
	return out, err
}

// GetBreakglassOfflineReceipt reads one reconciled emergency certificate.
func (s *Store) GetBreakglassOfflineReceipt(ctx context.Context, tenantID, requestID string) (BreakglassOfflineReceipt, error) {
	var out BreakglassOfflineReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+breakglassOfflineColumns+`
			  FROM breakglass_offline_receipts WHERE tenant_id = $1 AND request_id = $2`, tenantID, requestID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectExactlyOneRow(rows, scanBreakglassOfflineReceipt)
		return err
	})
	return out, err
}
