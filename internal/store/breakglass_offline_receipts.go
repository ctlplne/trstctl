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
		(tenant_id, request_id, subject, reason, requester, requester_named, approvals, fingerprint, issued_at, not_after, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT (tenant_id, request_id) DO NOTHING`,
		tenantID, r.RequestID, r.Subject, r.Reason, r.Requester, r.RequesterNamed, append([]string{}, r.Approvals...), r.Fingerprint,
		r.IssuedAt.UTC(), r.NotAfter.UTC(), int64(sequence)) // #nosec G115 -- bounded above (CWE-190)
	return err
}

// ListBreakglassOfflineReceipts returns the reconciled emergency certificates, newest first.
func (s *Store) ListBreakglassOfflineReceipts(ctx context.Context, tenantID string, limit int) ([]BreakglassOfflineReceipt, error) {
	var out []BreakglassOfflineReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT request_id, subject, reason, requester, requester_named, approvals, fingerprint, issued_at, not_after
			  FROM breakglass_offline_receipts WHERE tenant_id = $1 ORDER BY issued_at DESC, request_id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (BreakglassOfflineReceipt, error) {
			var r BreakglassOfflineReceipt
			return r, row.Scan(&r.RequestID, &r.Subject, &r.Reason, &r.Requester, &r.RequesterNamed, &r.Approvals, &r.Fingerprint,
				&r.IssuedAt, &r.NotAfter)
		})
		return err
	})
	return out, err
}
