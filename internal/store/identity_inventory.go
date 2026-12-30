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
	ReceiptID   string `json:"-"`
	Fingerprint string
	// ReceiptStatus records delivery, verification (including failure) or rollback.
	// A later probe can contradict a successful receipt without rewriting it.
	ProbeFailed   bool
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

// VerificationFailed keeps the agent's negative answer visible even between
// the delivery event and its separate verification receipt.
func (e InventoryEvidence) VerificationFailed() bool {
	return e.ProbeFailed || e.DeliveryVerificationFailed()
}

// DeliveryVerificationFailed excludes independent probes. A later probe
// failure cannot turn an earlier successful delivery into a retry candidate.
func (e InventoryEvidence) DeliveryVerificationFailed() bool {
	return e.ReceiptStatus == "verify_failed" || e.ReceiptReason == "agent_delivered_verification_failed"
}

// DeliveryStatus is the effective verdict for the bound destination. Keep
// ReceiptStatus intact for the rollback direction and the historical record.
func (e InventoryEvidence) DeliveryStatus() string {
	if e.VerificationFailed() {
		return "verify_failed"
	}
	return e.ReceiptStatus
}

// ConnectorVerified reports a completed delivery or rollback with a clean
// connector readback. A restore without readback or with a chain mismatch
// cannot supply that evidence.
func (e InventoryEvidence) ConnectorVerified() bool {
	return !e.VerificationFailed() && (e.ReceiptStatus == "verified" || (e.ReceiptStatus == "rolled_back" && e.ReceiptReason == "rolled_back_and_reverified"))
}

// IdentityCertificatePreviouslyServed answers a placement question only. A
// successful delivery to a former binding cannot prove installation here.
func (s *Store) IdentityCertificatePreviouslyServed(ctx context.Context, tenantID, identityID, fingerprint string) (bool, error) {
	var installed bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			  SELECT 1
			    FROM connector_delivery_receipts r
			    JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
			    LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			   WHERE r.tenant_id = $1 AND r.identity_id = $2 AND r.fingerprint = $3
			     AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL
			       OR i.attributes->>'deployment_target_id' = `+deliveryReceiptTargetID+`)
			     AND (`+confirmedServeSQL+` OR (r.destination = 'endpoint.renew' AND r.status = 'verified'))
			)`, tenantID, identityID, fingerprint).Scan(&installed)
	})
	return installed, err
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
			       r.identity_id::text, r.id::text, r.fingerprint, r.status, r.reason, r.updated_at,
			       coalesce(c.status = 'active', false),
			       coalesce(v.vantage, ''), v.last_checked_at, coalesce(v.failed, false)
			  FROM connector_delivery_receipts r
			  JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
			  LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			  CROSS JOIN LATERAL (SELECT `+deliveryReceiptTargetID+` AS target_id) binding
			  LEFT JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
			  LEFT JOIN LATERAL (
			        -- Each vantage has one current row. A good relay cannot
			        -- clear a local failure or vice versa. Ignore probes for
			        -- earlier deployments, including a previous use of this
			        -- leaf. A signed host readback can precede its receipt.
			        SELECT ev.vantage, ev.last_checked_at,
			               (NOT ev.reached OR ev.mismatch <> '' OR ev.observed_fingerprint <> r.fingerprint) AS failed
			          FROM endpoint_verifications ev
			         WHERE ev.tenant_id = r.tenant_id AND ev.endpoint_id = binding.target_id
			           AND (ev.expected_fingerprint = r.fingerprint
			                OR (ev.expected_fingerprint = '' AND ev.observed_fingerprint = r.fingerprint))
			           AND (CASE WHEN ev.event_sequence > 0 AND coalesce(r.latest_event_sequence, 0) > 0
			                     THEN ev.event_sequence > r.latest_event_sequence
			                     ELSE ev.last_checked_at >= date_trunc('second', r.updated_at) END
			                OR (ev.vantage = 'local' AND ev.reached AND ev.mismatch = ''
			                    AND ev.observed_fingerprint = r.fingerprint
			                    AND r.reason IN ('agent_delivered_and_verified', 'endpoint_serving_deployed_identity', 'rolled_back_and_reverified')))
			         ORDER BY failed DESC, ev.event_sequence DESC, ev.last_checked_at DESC LIMIT 1) v ON true
			 WHERE r.tenant_id = $1 AND r.identity_id = ANY($2::uuid[]) AND r.fingerprint <> ''
			   AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL OR i.attributes->>'deployment_target_id' = binding.target_id)
			   AND ((r.destination IN ('connector.deploy', 'endpoint.renew') AND r.status IN ('delivered', 'verified', 'verify_failed'))
			     OR (r.destination = 'connector.rollback' AND r.status = 'rolled_back'))
			 ORDER BY r.identity_id, coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC,
			          (r.status = 'verify_failed') DESC, r.id DESC`, tenantID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id string
			e  InventoryEvidence
		)
		if err := rows.Scan(&id, &e.ReceiptID, &e.Fingerprint, &e.ReceiptStatus, &e.ReceiptReason, &e.DeliveredAt, &e.Active, &e.ObservedVantage, &e.ObservedAt, &e.ProbeFailed); err != nil {
			return nil, err
		}
		if e.VerificationFailed() {
			e.ObservedVantage, e.ObservedAt = "", nil
		}
		out[id] = e
	}
	return out, rows.Err()
}

// Where a delivery stands whose certificate no target has taken yet.
const (
	DeliveryFailed  = "delivery_failed"
	DeliveryPending = "delivering"
)

// IdentityOpenDeliveries returns, for the ids whose certificate is not on its
// destination yet, DeliveryFailed when the newest attempt there failed (also
// while it is retried), and otherwise DeliveryPending while a delivery waits.
func (s *Store) IdentityOpenDeliveries(ctx context.Context, tenantID string, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT identity_id FROM (
			  SELECT DISTINCT ON (r.identity_id) r.identity_id::text AS identity_id, r.status
			    FROM connector_delivery_receipts r
			    JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
			    LEFT JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
			    LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			    CROSS JOIN LATERAL (SELECT `+deliveryReceiptTargetID+` AS target_id) binding
			   WHERE r.tenant_id = $1 AND r.identity_id = ANY($2::uuid[])
			     -- A host or relay reports a failed attempt without a fingerprint.
			     AND (c.status = 'active' OR (r.fingerprint = '' AND r.status = 'failed'))
			     AND r.destination IN ('connector.deploy', 'endpoint.renew')
			     AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL OR i.attributes->>'deployment_target_id' = binding.target_id)
			   ORDER BY r.identity_id, coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC) newest
			 WHERE status = 'failed'`, tenantID, ids)
		if err != nil {
			return err
		}
		failed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range failed {
			out[id] = DeliveryFailed
		}
		rows, err = tx.Query(ctx, `
			SELECT DISTINCT convert_from(payload, 'UTF8')::jsonb ->> 'identity_id'
			  FROM outbox
			 WHERE tenant_id = $1 AND destination IN ('connector.deploy', 'endpoint.renew')
			   AND status IN ('pending', 'processing')
			   AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = ANY($2::text[])`, tenantID, ids)
		if err != nil {
			return err
		}
		pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, id := range pending {
			if out[id] == "" {
				out[id] = DeliveryPending
			}
		}
		return err
	})
	return out, err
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
