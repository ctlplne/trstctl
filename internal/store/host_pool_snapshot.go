// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// HostPoolMember is public routing and receipt evidence only. A pool uses
// distinct keys and certificates. Matching DNS names never establish membership.
type HostPoolMember struct {
	RootID, IdentityID, Name, Status, OwnerID        string
	IssuerSource, IssuerID, Profile, Algorithm       string
	TargetID, TargetName, Revision, Address, AgentID string
	Enabled, Paused                                  bool
	Delivery                                         InventoryEvidence
	CertificateID, ObservedFingerprint               string
	SignedForTarget                                  bool
}

// HostPoolSnapshot reads membership, receipts and current route revisions in
// one snapshot. Return one extra member to flag a group too large to review.
// Keep unavailable targets in the denominator.
func (s *Store) HostPoolSnapshot(ctx context.Context, tenantID, id string) ([]HostPoolMember, error) {
	var members []HostPoolMember
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		members, err = s.HostPoolSnapshotTx(ctx, tx, tenantID, id)
		return err
	})
	return members, err
}

// HostPoolSnapshotTx is HostPoolSnapshot inside the caller's transaction.
func (s *Store) HostPoolSnapshotTx(ctx context.Context, tx pgx.Tx, tenantID, id string) ([]HostPoolMember, error) {
	var members []HostPoolMember
	rows, err := tx.Query(ctx, `WITH selected AS (
 SELECT coalesce(nullif(attributes->>'endpoint_pool_identity_id',''),id::text) AS root
 FROM identities WHERE tenant_id=$1 AND id=$2 AND kind IN ('x509_certificate','x509')
 AND length(attributes->>'endpoint_preview_sha256')=64
 )
 SELECT s.root,i.id::text,i.name,i.status,coalesce(i.owner_id::text,''),
 coalesce(i.attributes->>'issuing_authority_source',''),coalesce(i.attributes->>'issuing_authority_id',''),
 coalesce(i.attributes->>'profile_name',''),coalesce(i.attributes->>'subject_key_algorithm',''),
 coalesce(i.attributes->>'deployment_target_id',''),coalesce(t.name,''),coalesce(t.revision_id,''),
 coalesce(t.config->>'verify_address',''),coalesce(a.id::text,''),
 coalesce(t.enabled AND t.config->>'executor'='agent' AND t.config->>'required_agent_role'='host'
   AND t.config->>'verify_server_name'=i.name AND a.id IS NOT NULL,false),
 coalesce(i.attributes->'renewal_paused' ? t.id::text,false)
 FROM selected s JOIN identities i ON i.tenant_id=$1 AND (i.id::text=s.root OR i.attributes->>'endpoint_pool_identity_id'=s.root)
 LEFT JOIN deployment_targets t ON t.tenant_id=i.tenant_id AND t.id::text=i.attributes->>'deployment_target_id'
 LEFT JOIN agents a ON a.tenant_id=t.tenant_id AND a.id::text=t.config->>'required_agent_id'
    AND a.offboarded_at IS NULL AND 'host'=ANY(a.roles)
 WHERE i.tenant_id=$1 AND i.kind IN ('x509_certificate','x509')
 ORDER BY i.id::text=s.root DESC,t.name,i.id LIMIT $3`, tenantID, id, MaxApplicationBackends+1)
	if err != nil {
		return members, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var m HostPoolMember
		if err := rows.Scan(&m.RootID, &m.IdentityID, &m.Name, &m.Status, &m.OwnerID, &m.IssuerSource, &m.IssuerID, &m.Profile, &m.Algorithm, &m.TargetID, &m.TargetName, &m.Revision, &m.Address, &m.AgentID, &m.Enabled, &m.Paused); err != nil {
			return members, err
		}
		members = append(members, m)
		ids = append(ids, m.IdentityID)
	}
	if err := rows.Err(); err != nil {
		return members, err
	}
	if len(ids) < 2 || len(ids) > MaxApplicationBackends {
		return members, nil
	}
	evidence, err := identityInventoryEvidenceTx(ctx, tx, tenantID, ids)
	if err != nil {
		return members, err
	}
	// A signed check for an old target revision is historical. Keep it visible
	// but never use it as evidence that a replacement listener is healthy.
	var receipts []string
	byReceipt := map[string]*HostPoolMember{}
	for i := range members {
		m := &members[i]
		m.Delivery = evidence[m.IdentityID]
		if key := m.Delivery.ReceiptID; key != "" {
			receipts = append(receipts, key)
			byReceipt[key] = m
		}
	}
	if len(receipts) == 0 {
		return members, nil
	}
	proofs, err := tx.Query(ctx, `SELECT r.id::text,coalesce(c.id::text,''),coalesce(v.observed_fingerprint,''),
 coalesce(signed.state='verified' AND signed.signature<>'' AND signed.agent=a.name
   AND signed.outcome='verified' AND signed.kind='endpoint.renew'
   AND c.key_generated_by=a.name AND c.key_origin IN ('host_agent','device')
   AND c.revoked_at IS NULL AND c.status='active' AND c.not_before<=now() AND c.not_after>now()
   AND routing.intent->>'identity_id'=r.identity_id::text AND routing.intent->>'target_id'=t.id::text
   AND routing.intent->>'target_revision'=t.revision_id AND routing.intent->'target_config'=t.config
   AND routing.intent->>'connector'=t.type,false)
 FROM connector_delivery_receipts r
 LEFT JOIN certificates c ON c.tenant_id=r.tenant_id AND c.fingerprint=r.fingerprint
 LEFT JOIN deployment_targets t ON t.tenant_id=r.tenant_id AND t.id=r.bound_target_id
 LEFT JOIN agents a ON a.tenant_id=t.tenant_id AND a.id::text=t.config->>'required_agent_id'
 LEFT JOIN outbox o ON o.tenant_id=r.tenant_id AND o.destination='endpoint.renew' AND o.required_agent_id=a.id
    AND (o.idempotency_key||':verified'=r.idempotency_key OR o.idempotency_key=r.idempotency_key)
 LEFT JOIN agent_job_receipts signed ON signed.tenant_id=o.tenant_id AND signed.job_id=o.id AND signed.attempt=r.attempts
 CROSS JOIN LATERAL (SELECT CASE WHEN o.destination='endpoint.renew' THEN convert_from(o.payload,'UTF8')::jsonb END AS intent) routing
 LEFT JOIN endpoint_verifications v ON v.tenant_id=r.tenant_id AND v.endpoint_id=t.id::text
    AND v.vantage='local' AND v.expected_fingerprint=r.fingerprint
 WHERE r.tenant_id=$1 AND r.id=ANY($2::uuid[])`, tenantID, receipts)
	if err != nil {
		return members, err
	}
	defer proofs.Close()
	for proofs.Next() {
		var rid, cert, observed string
		var verified bool
		if err := proofs.Scan(&rid, &cert, &observed, &verified); err != nil {
			return members, err
		}
		m := byReceipt[rid]
		m.CertificateID, m.ObservedFingerprint, m.SignedForTarget = cert, observed, verified
	}
	return members, proofs.Err()
}
