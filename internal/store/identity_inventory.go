// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// The certificate inventory's delivery evidence (A244): for each identity,
// the certificate its latest completed delivery carried, whether that
// certificate is still the identity's active one, and whether anything saw
// an endpoint serve it — the connector reading it back, or an endpoint
// verification from a local or relay vantage.

// Read the registered destination off the permanent receipt. A pre-v4
// receipt can also establish its destination while the original command
// remains. Host renewal commands order work by identity and carry the
// target ID in their public routing data.
const deliveryReceiptTargetID = `coalesce(r.bound_target_id::text, CASE
	WHEN job.destination = r.destination AND starts_with(job.effect_lane, '` + ConnectorTargetLanePrefix + `')
		THEN substr(job.effect_lane, length('` + ConnectorTargetLanePrefix + `') + 1)
	WHEN job.destination = 'endpoint.renew' AND r.destination IN ('connector.deploy', 'endpoint.renew')
		THEN convert_from(job.payload, 'UTF8')::jsonb ->> 'target_id'
	END)`

// InventoryEvidence is one identity's delivery evidence.
type InventoryEvidence struct {
	Fingerprint string
	// ReceiptStatus is the delivery's: delivered, verified (read back) or
	// rolled_back.
	ReceiptStatus string
	ReceiptReason string
	DeliveredAt   time.Time
	// Active reports that the delivered certificate is still active: no
	// renewal superseded it and nothing revoked it.
	Active bool
	// ObservedVantage and ObservedAt name the newest clean endpoint
	// verification that saw the certificate served; empty when none did.
	ObservedVantage string
	ObservedAt      *time.Time
}

// ConnectorVerified reports a completed delivery or rollback with a clean
// connector readback. A restore without readback or with a chain mismatch
// cannot supply that evidence.
func (e InventoryEvidence) ConnectorVerified() bool {
	return e.ReceiptStatus == "verified" || (e.ReceiptStatus == "rolled_back" && e.ReceiptReason == "rolled_back_and_reverified")
}

// IdentityInventoryEvidence returns the delivery evidence for each identity in
// ids that has a completed delivery.
func (s *Store) IdentityInventoryEvidence(ctx context.Context, tenantID string, ids []string) (map[string]InventoryEvidence, error) {
	out := map[string]InventoryEvidence{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = identityInventoryEvidenceTx(ctx, tx, tenantID, ids)
		return err
	})
	return out, err
}

func identityInventoryEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) (map[string]InventoryEvidence, error) {
	out := map[string]InventoryEvidence{}
	rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (r.identity_id)
			       r.identity_id::text, r.fingerprint, r.status, r.reason, r.updated_at,
			       coalesce(c.status = 'active', false),
			       coalesce(v.vantage, ''), v.last_checked_at
			  FROM connector_delivery_receipts r
			  JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
			  LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			  CROSS JOIN LATERAL (SELECT `+deliveryReceiptTargetID+` AS target_id) binding
			  LEFT JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
			  LEFT JOIN LATERAL (
			        SELECT vantage, last_checked_at FROM endpoint_verifications ev
			         WHERE ev.tenant_id = r.tenant_id AND ev.endpoint_id = binding.target_id AND ev.observed_fingerprint = r.fingerprint
			           AND ev.reached AND ev.mismatch = ''
			         ORDER BY ev.last_checked_at DESC LIMIT 1) v ON true
			 WHERE r.tenant_id = $1 AND r.identity_id = ANY($2::uuid[]) AND r.fingerprint <> ''
			   AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL OR i.attributes->>'deployment_target_id' = binding.target_id)
			   AND ((r.destination IN ('connector.deploy', 'endpoint.renew') AND r.status IN ('delivered', 'verified'))
			     OR (r.destination = 'connector.rollback' AND r.status = 'rolled_back'))
			 ORDER BY r.identity_id, r.updated_at DESC, r.id DESC`, tenantID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id string
			e  InventoryEvidence
		)
		if err := rows.Scan(&id, &e.Fingerprint, &e.ReceiptStatus, &e.ReceiptReason, &e.DeliveredAt, &e.Active, &e.ObservedVantage, &e.ObservedAt); err != nil {
			return nil, err
		}
		out[id] = e
	}
	return out, rows.Err()
}

// IdentityApprovals lists an identity's newest operation approvals, any
// status.
func (s *Store) IdentityApprovals(ctx context.Context, tenantID, identityID string, limit int) ([]OperationApprovalRequest, error) {
	return s.IdentityApprovalsPage(ctx, tenantID, identityID, nil, limit)
}

// IdentityApprovalCursor is where a newest-first page of an identity's
// approval requests continues: strictly older than this request.
type IdentityApprovalCursor struct {
	CreatedAt time.Time
	ID        string
}

// IdentityApprovalsPage is the identity's approval requests newest first,
// strictly older than after when it is set (A244-L3), at most limit (1-50).
func (s *Store) IdentityApprovalsPage(ctx context.Context, tenantID, identityID string, after *IdentityApprovalCursor, limit int) ([]OperationApprovalRequest, error) {
	if limit <= 0 || limit > 50 {
		limit = 50
	}
	var out []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT ` + operationApprovalColumns + ` FROM operation_approval_requests r
			WHERE r.tenant_id = $1 AND r.resource_kind = 'identity' AND r.resource_id = $2
			ORDER BY r.created_at DESC, r.id DESC LIMIT $3`
		args := []any{tenantID, identityID, limit}
		if after != nil {
			query = `SELECT ` + operationApprovalColumns + ` FROM operation_approval_requests r
			WHERE r.tenant_id = $1 AND r.resource_kind = 'identity' AND r.resource_id = $2
			  AND (r.created_at, r.id) < ($4::timestamptz, $5::uuid)
			ORDER BY r.created_at DESC, r.id DESC LIMIT $3`
			args = append(args, after.CreatedAt, after.ID)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			request, err := scanOperationApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, request)
		}
		return rows.Err()
	})
	return out, err
}
