// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// PAMReachApproval is the newest approved privileged-session request of one person for one
// account or host: who could open what, and who approved it.
type PAMReachApproval struct {
	ApprovalRequestID string
	Requester         string
	ResourceName      string
	Status            string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	Approvers         []string
	// SoleOperator is set when the requester approved their own request under
	// the tenant's single-operator mode.
	SoleOperator bool
}

// ListPAMReachApprovals returns, for each person and each account or host and role, the newest
// privileged-session request that was approved and created in [from, to). A request that was
// approved could be opened until its deadline, whether or not it was. It reads one row more than
// limit, so that a caller can tell a complete answer from a cut one.
func (s *Store) ListPAMReachApprovals(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]PAMReachApproval, error) {
	var out []PAMReachApproval
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (r.requester, r.resource_name)
			       r.id::text, r.requester, r.resource_name, r.status, r.created_at, r.expires_at,
			       COALESCE((SELECT array_agg(d.approver ORDER BY d.approver) FROM operation_approval_decisions d
			                  WHERE d.tenant_id = r.tenant_id AND d.request_id = r.id AND d.decision = 'approve'), '{}'),
			       COALESCE((SELECT bool_or(d.sole_operator) FROM operation_approval_decisions d
			                  WHERE d.tenant_id = r.tenant_id AND d.request_id = r.id AND d.decision = 'approve'), false)
			  FROM operation_approval_requests r
			 WHERE r.tenant_id = $1 AND r.resource_kind = 'pam' AND r.action = 'activate'
			   AND r.resource_id LIKE 'pam:%' AND r.status IN ('approved', 'consumed')
			   AND r.created_at >= $2 AND r.created_at < $3
			 ORDER BY r.requester, r.resource_name, r.created_at DESC, r.id LIMIT $4`, tenantID, from, to, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (PAMReachApproval, error) {
			var item PAMReachApproval
			err := row.Scan(&item.ApprovalRequestID, &item.Requester, &item.ResourceName, &item.Status,
				&item.CreatedAt, &item.ExpiresAt, &item.Approvers, &item.SoleOperator)
			return item, err
		})
		return err
	})
	return out, err
}
