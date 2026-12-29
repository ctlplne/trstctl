// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// deliveredByAnotherSQL holds for a rollback receipt r that put back a certificate which
// another identity delivered. A replacement's rollback restores the certificate of the
// identity it replaced; that certificate stays the original's, so revoking the
// replacement must not revoke it.
func deliveredByAnotherSQL(identity string) string {
	return `(EXISTS (SELECT 1 FROM connector_delivery_receipts other
      WHERE other.tenant_id=$1 AND other.fingerprint=r.fingerprint AND other.identity_id<>` + identity + `
        AND other.destination='connector.deploy' AND other.status IN ('delivered','verified'))
    AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts mine
      WHERE mine.tenant_id=$1 AND mine.fingerprint=r.fingerprint AND mine.identity_id=` + identity + `
        AND mine.destination='connector.deploy' AND mine.status IN ('delivered','verified')))`
}

// identityRevocationBinding joins a certificate to an identity by exact issuance
// or delivery evidence. The agent CSR key matches by whole segment in both its
// shapes; callers first hand the transaction the identity's job references
// (agentCSRRefsForIdentityTx).
var identityRevocationBinding = `(
    EXISTS (SELECT 1 FROM connector_delivery_receipts r
     WHERE r.tenant_id=$1 AND r.identity_id=$2 AND r.fingerprint=certificates.fingerprint
      AND COALESCE(certificates.issuance_idempotency_key,'') NOT LIKE 'host-adopted:%'
      AND COALESCE(certificates.source,'') NOT LIKE 'host-adopted:%'
      AND ((r.destination='connector.deploy' AND r.status IN ('delivered','verified'))
       OR (r.destination='connector.rollback' AND r.status='rolled_back' AND NOT ` + deliveredByAnotherSQL("$2") + `)))
    OR EXISTS (SELECT 1 FROM identity_transitions t
     WHERE t.tenant_id=$1 AND t.identity_id=$2
      AND ((t.event_type='identity.issued'
       AND certificates.issuance_idempotency_key='issue:transition:' || t.idempotency_key)
       OR (t.event_type='identity.renewing'
       AND certificates.issuance_idempotency_key='renew:transition:' || t.idempotency_key)))
    OR EXISTS (SELECT 1 FROM outbox j
     WHERE j.tenant_id=$1 AND j.destination IN ('ca.issue','ca.renew','endpoint.renew')
      AND convert_from(j.payload,'UTF8')::jsonb->>'identity_id'=$2::text
      AND ((j.destination='endpoint.renew' AND j.required_agent_role IN ('host', 'host_led', 'network')
       AND ` + agentCSRKeyJoinSQL("certificates.issuance_idempotency_key", "j.id::text") + `)
       OR (j.destination='ca.issue' AND certificates.issuance_idempotency_key='issue:' || j.idempotency_key)
       OR (j.destination='ca.renew' AND certificates.issuance_idempotency_key='renew:' || j.idempotency_key)))
   )`

// identityCertificatesSQL is a WITH clause that ends in bound (id): every certificate that
// identityRevocationBinding ties to the identity $2 of the tenant $1. That condition suits
// one certificate. Put to each certificate of a tenant it also reads the tenant's jobs each
// time, and with ten thousand endpoints one identity's page ran into the statement timeout.
// Here the few jobs, transitions and receipts of the identity look up their certificates.
var identityCertificatesSQL = identityCertificates(ownDeliverySQL+`
       OR (r.destination='connector.rollback' AND r.status='rolled_back' AND NOT `+deliveredByAnotherSQL("$2::uuid")+`)`, "")

// certificatesOfIdentitySQL is identityCertificatesSQL without what the identity only went back
// to: that can be a certificate which a host found, or one of somebody else. It also counts
// the identity's own renewals: one that ran by itself has no request key, and its job, which
// says the same, is gone after a day.
var certificatesOfIdentitySQL = identityCertificates(ownDeliverySQL, `
    UNION
    SELECT c.id FROM lifecycle_rotation_runs run JOIN certificates c ON c.tenant_id=$1 AND c.fingerprint=run.successor_fingerprint
     WHERE run.tenant_id=$1 AND run.identity_id=$2::uuid AND run.successor_fingerprint<>''`)

const ownDeliverySQL = `(r.destination='connector.deploy' AND r.status IN ('delivered','verified'))`

func identityCertificates(deliveries, further string) string {
	return `WITH job AS MATERIALIZED (
    SELECT j.id::text AS id, j.destination, j.idempotency_key, ` + agentCSRRefsSQL("j.id::text") + ` AS ref FROM outbox j
     WHERE j.tenant_id=$1 AND j.destination IN ('ca.issue','ca.renew','endpoint.renew')
      AND convert_from(j.payload,'UTF8')::jsonb->>'identity_id'=$2::uuid::text
      AND (j.destination<>'endpoint.renew' OR j.required_agent_role IN ('host', 'host_led', 'network'))
  ), bound AS (
    SELECT c.id FROM connector_delivery_receipts r
      JOIN certificates c ON c.tenant_id=$1 AND c.fingerprint=r.fingerprint
     WHERE r.tenant_id=$1 AND r.identity_id=$2::uuid
      AND COALESCE(c.issuance_idempotency_key,'') NOT LIKE 'host-adopted:%'
      AND COALESCE(c.source,'') NOT LIKE 'host-adopted:%'
      AND (` + deliveries + `)
    UNION
    SELECT c.id FROM (
       SELECT CASE t.event_type WHEN 'identity.issued' THEN 'issue:transition:' ELSE 'renew:transition:' END || t.idempotency_key AS key
         FROM identity_transitions t
        WHERE t.tenant_id=$1 AND t.identity_id=$2::uuid AND t.event_type IN ('identity.issued','identity.renewing')
       UNION ALL
       SELECT CASE job.destination WHEN 'ca.issue' THEN 'issue:' ELSE 'renew:' END || job.idempotency_key
         FROM job WHERE job.destination IN ('ca.issue','ca.renew')) issued
      JOIN certificates c ON c.tenant_id=$1 AND c.issuance_idempotency_key=issued.key AND c.issuance_idempotency_key<>''
    UNION
    SELECT c.id FROM job JOIN certificates c ON c.tenant_id=$1 AND split_part(c.issuance_idempotency_key,':',2)=job.id
     WHERE job.destination='endpoint.renew' AND split_part(c.issuance_idempotency_key,':',1)='agentcsr'
    UNION
    SELECT c.id FROM job JOIN certificates c ON c.tenant_id=$1 AND split_part(c.issuance_idempotency_key,':',3)=job.ref
     WHERE job.destination='endpoint.renew' AND c.issuance_idempotency_key LIKE 'agentcsr:v2:%'` + further + `
  )`
}

// CertificateBoundToAnotherIdentity checks exact issuance and delivery facts
// before an existing certificate is named as a predecessor for a new identity.
func (s *Store) CertificateBoundToAnotherIdentity(ctx context.Context, tenantID, identityID, fingerprint string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForFingerprintTx(ctx, tx, tenantID, fingerprint); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates c
   WHERE c.tenant_id=$1 AND c.fingerprint=$3 AND (
     EXISTS (SELECT 1 FROM connector_delivery_receipts r
       WHERE r.tenant_id=$1 AND r.fingerprint=c.fingerprint AND r.identity_id IS NOT NULL
         AND r.identity_id<>$2::uuid
         AND ((r.destination='connector.deploy' AND r.status IN ('delivered','verified'))
           OR (r.destination='connector.rollback' AND r.status='rolled_back' AND NOT `+deliveredByAnotherSQL("r.identity_id")+`)))
     OR EXISTS (SELECT 1 FROM identity_transitions t
       WHERE t.tenant_id=$1 AND t.identity_id<>$2::uuid
         AND ((t.event_type='identity.issued'
           AND c.issuance_idempotency_key='issue:transition:' || t.idempotency_key)
           OR (t.event_type='identity.renewing'
           AND c.issuance_idempotency_key='renew:transition:' || t.idempotency_key)))
     OR EXISTS (SELECT 1 FROM lifecycle_rotation_runs run
       WHERE run.tenant_id=$1 AND run.successor_fingerprint=c.fingerprint AND run.successor_fingerprint<>''
         AND run.identity_id<>$2::uuid)
     OR EXISTS (SELECT 1 FROM outbox j
       WHERE j.tenant_id=$1 AND j.destination IN ('ca.issue','ca.renew','endpoint.renew')
         AND convert_from(j.payload,'UTF8')::jsonb->>'identity_id'<>$2::text
         AND ((j.destination='endpoint.renew' AND j.required_agent_role IN ('host', 'host_led', 'network')
           AND `+agentCSRKeyJoinSQL("c.issuance_idempotency_key", "j.id::text")+`)
           OR (j.destination='ca.issue' AND c.issuance_idempotency_key='issue:' || j.idempotency_key)
           OR (j.destination='ca.renew' AND c.issuance_idempotency_key='renew:' || j.idempotency_key)))
   ))`, tenantID, identityID, fingerprint).Scan(&found)
	})
	return found, err
}

// LatestActiveIdentityCertificate returns the most recently recorded active
// leaf backed by issuance or delivery for this exact identity. Filter before
// limiting so an arbitrary amount of history cannot hide the current leaf.
func (s *Store) LatestActiveIdentityCertificate(ctx context.Context, tenantID, identityID string) (Certificate, bool, error) {
	var c Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return activeIdentityCertificateTx(ctx, tx, tenantID, identityID, &c)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	return c, err == nil, err
}

func activeIdentityCertificateTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, c *Certificate) error {
	if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
		return err
	}
	return scanCertificate(tx.QueryRow(ctx, identityCertificatesSQL+` SELECT `+certificateColumns+` FROM certificates
            WHERE tenant_id=$1 AND status='active' AND id IN (SELECT bound.id FROM bound)
            ORDER BY created_at DESC,id DESC LIMIT 1`, tenantID, identityID), c)
}

// IdentityRevocationCertificates follows exact issuance or delivery evidence.
// Owner/SAN similarity is not authority to revoke a different identity's leaf.
// Superseded certificates remain candidates: rollback can make them serve again.
// The caller reviews a bounded set of exact certificates.
func (s *Store) IdentityRevocationCertificates(ctx context.Context, tenantID, identityID string, limit int) ([]Certificate, error) {
	if limit <= 0 || limit > 101 {
		limit = 101
	}
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, identityCertificatesSQL+` SELECT `+certificateColumns+` FROM certificates
   WHERE tenant_id=$1 AND status <> 'revoked' AND id IN (SELECT bound.id FROM bound)
   ORDER BY created_at,id LIMIT $3`, tenantID, identityID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cert Certificate
			if err := scanCertificate(rows, &cert); err != nil {
				return err
			}
			out = append(out, cert)
		}
		return rows.Err()
	})
	return out, err
}

// IdentityRevocationCertificatesPage advances past the last inspected row,
// including a predecessor whose issuing authority can no longer sign a CRL.
// The newest certificate is considered first so a served successor is reached
// before a long history of predecessors. The cursor is a certificate returned
// by an earlier page for this identity.
func (s *Store) IdentityRevocationCertificatesPage(ctx context.Context, tenantID, identityID string, after *Certificate, limit int) ([]Certificate, error) {
	if limit <= 0 || limit > 101 {
		limit = 101
	}
	var afterTime, afterID any
	if after != nil {
		if after.ID == "" || after.CreatedAt.IsZero() {
			return nil, errors.New("store: incomplete identity revocation cursor")
		}
		afterTime, afterID = after.CreatedAt, after.ID
	}
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, identityCertificatesSQL+` SELECT `+certificateColumns+` FROM certificates
   WHERE tenant_id=$1 AND status <> 'revoked' AND id IN (SELECT bound.id FROM bound)
     AND ($3::timestamptz IS NULL OR (created_at,id) < ($3::timestamptz,$4::uuid))
   ORDER BY created_at DESC,id DESC LIMIT $5`, tenantID, identityID, afterTime, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Distinguish a completed retry from a missing identity/certificate binding.
// Similar owner or subject text cannot justify reporting zero-leaf completion.
func (s *Store) IdentityHasRevocationEvidence(ctx context.Context, tenantID, identityID string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, identityCertificatesSQL+` SELECT EXISTS (SELECT 1 FROM certificates
   WHERE tenant_id=$1 AND id IN (SELECT bound.id FROM bound))`, tenantID, identityID).Scan(&found)
	})
	return found, err
}

// IdentityOwnsCertificateFingerprintTx binds an incident-time containment
// command to an exact certificate issued or delivered for this identity. It
// includes already revoked leaves because those are the most urgent to remove
// from a live listener. Similar owner or SAN text grants no authority.
func (s *Store) IdentityOwnsCertificateFingerprintTx(ctx context.Context, tx pgx.Tx,
	tenantID, identityID, fingerprint string) (bool, error) {
	var found bool
	if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
		return false, err
	}
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates
	  WHERE tenant_id=$1 AND fingerprint=$3 AND `+identityRevocationBinding+`)`,
		tenantID, identityID, fingerprint).Scan(&found)
	return found, err
}

// IdentityHostedCertificateFingerprintTx binds an installed-material purge to
// the leaf a host serves for an identity. It accepts everything
// IdentityOwnsCertificateFingerprintTx does and also a host-adopted
// predecessor that a signed rollback result for this identity restored on its
// target: that pair is installed on the host and is exactly what a takedown
// must remove, though it is not the identity's issued leaf and so is never a
// revocation candidate for it. The host agent still removes nothing unless the
// installed fingerprint matches.
func (s *Store) IdentityHostedCertificateFingerprintTx(ctx context.Context, tx pgx.Tx,
	tenantID, identityID, fingerprint string) (bool, error) {
	var found bool
	if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
		return false, err
	}
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates
	  WHERE tenant_id=$1 AND fingerprint=$3 AND (`+identityRevocationBinding+`
	    OR EXISTS (SELECT 1 FROM connector_delivery_receipts r
	      WHERE r.tenant_id=$1 AND r.identity_id=$2 AND r.fingerprint=certificates.fingerprint
	        AND r.destination='connector.rollback' AND r.status='rolled_back')))`,
		tenantID, identityID, fingerprint).Scan(&found)
	return found, err
}

// IdentityHostedCertificateFingerprint is the pooled form of
// IdentityHostedCertificateFingerprintTx.
func (s *Store) IdentityHostedCertificateFingerprint(ctx context.Context,
	tenantID, identityID, fingerprint string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var readErr error
		found, readErr = s.IdentityHostedCertificateFingerprintTx(ctx, tx, tenantID, identityID, fingerprint)
		return readErr
	})
	return found, err
}

func (s *Store) IdentityOwnsCertificateFingerprint(ctx context.Context,
	tenantID, identityID, fingerprint string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var readErr error
		found, readErr = s.IdentityOwnsCertificateFingerprintTx(ctx, tx, tenantID, identityID, fingerprint)
		return readErr
	})
	return found, err
}
