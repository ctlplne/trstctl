// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// PAMReach is one way in which a person could open an account or a host: who, what, and who
// approved it.
type PAMReach struct {
	// ID is the approval request, or the session or check-out of an emergency.
	ID           string
	Person       string
	ResourceName string
	// Opened says that the person did open it, or was shown the password.
	Opened bool
	// Checkout is set when the person gets the password itself and not a session.
	Checkout bool
	// Emergency is set when a responder opened it without a review.
	Emergency bool
	At        time.Time
	Approvers []string
	// SoleOperator is set when the requester approved their own request under
	// the tenant's single-operator mode.
	SoleOperator bool
}

// ListPAMReach returns, for each person and each account or host and role, one request for a
// session or a password that was approved and created in [from, to), and one opening as an
// emergency. An opened one comes before a newer one that was not. A request that was approved
// could be opened until its deadline: it counts although it expired unused or was taken back
// later. It reads one row more than limit, so that a caller can tell a complete answer from a
// cut one.
func (s *Store) ListPAMReach(ctx context.Context, tenantID string, from, to time.Time, limit int) ([]PAMReach, error) {
	var out []PAMReach
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH reach AS (
			  SELECT r.id::text AS id, r.requester AS person, r.resource_name, r.status = 'consumed' AS opened,
			         r.resource_kind = 'pam_checkout' AS checkout, false AS emergency, r.created_at AS at,
			         d.approvers, d.sole_operator
			    FROM operation_approval_requests r
			   CROSS JOIN LATERAL (
			     SELECT count(*) AS approvals, COALESCE(array_agg(d.approver ORDER BY d.approver), '{}') AS approvers,
			            COALESCE(bool_or(d.sole_operator), false) AS sole_operator
			       FROM operation_approval_decisions d
			      WHERE d.tenant_id = r.tenant_id AND d.request_id = r.id AND d.decision = 'approve'
			   ) d
			   WHERE r.tenant_id = $1 AND r.created_at >= $2 AND r.created_at < $3
			     AND (r.resource_kind = 'pam' AND r.action = 'activate' AND r.resource_id LIKE 'pam:%'
			          OR r.resource_kind = 'pam_checkout' AND r.action = 'reveal')
			     AND (r.status IN ('approved', 'consumed') OR d.approvals >= r.required_approvals)
			  UNION ALL
			  SELECT g.session_id::text, g.responder, g.target_type || '/' || g.target_id || ':' || g.role, true,
			         g.target_type = 'breakglass', true, g.opened_at, '{}', false
			    FROM pam_emergency_grants g
			   WHERE g.tenant_id = $1 AND g.opened_at >= $2 AND g.opened_at < $3
			)
			SELECT DISTINCT ON (person, resource_name, emergency)
			       id, person, resource_name, opened, checkout, emergency, at, approvers, sole_operator
			  FROM reach ORDER BY person, resource_name, emergency, opened DESC, at DESC, id LIMIT $4`, tenantID, from, to, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (PAMReach, error) {
			var item PAMReach
			err := row.Scan(&item.ID, &item.Person, &item.ResourceName, &item.Opened, &item.Checkout, &item.Emergency,
				&item.At, &item.Approvers, &item.SoleOperator)
			return item, err
		})
		return err
	})
	return out, err
}
