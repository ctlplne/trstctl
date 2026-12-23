// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ListPAMRequestsByRequester returns one page of the privileged-access
// requests a person made, newest first. Only the requester's own rows are
// selected, so the caller needs no further filter. Status is the effective
// one: a request whose deadline passed reads expired even before the expiry
// command has been projected.
func (s *Store) ListPAMRequestsByRequester(ctx context.Context, tenantID, requester string, limit int, before *time.Time, beforeID string) ([]OperationApprovalRequest, error) {
	if limit <= 0 || limit > 101 {
		limit = 101
	}
	var out []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		now := time.Now()
		rows, err := tx.Query(ctx, `
			SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
			 WHERE r.tenant_id = $1 AND r.requester = $2
			   AND r.resource_kind = 'pam' AND r.action = 'activate'
			   AND r.resource_id LIKE 'pam:%'
			   AND ($4::timestamptz IS NULL OR (r.created_at, r.id) < ($4, NULLIF($5, '')::uuid))
			 ORDER BY r.created_at DESC, r.id DESC LIMIT $3`,
			tenantID, requester, limit, before, beforeID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OperationApprovalRequest, error) {
			return scanOperationApproval(row)
		})
		if err != nil {
			return err
		}
		for i := range out {
			active := out[i].Status == ApprovalStatusPending || out[i].Status == ApprovalStatusApproved
			if active && !now.Before(out[i].ExpiresAt) {
				out[i].Status = ApprovalStatusExpired
			} else if active && out[i].ApprovalCount > 0 {
				if out[i].ApprovalCount, err = s.countIndependentOperationApprovalsTx(ctx, tx, tenantID, out[i].ID, out[i]); err != nil {
					return err
				}
				if out[i].Status == ApprovalStatusApproved && out[i].ApprovalCount < out[i].RequiredApprovals {
					out[i].Status = ApprovalStatusPending
				}
			}
		}
		return nil
	})
	return out, err
}
