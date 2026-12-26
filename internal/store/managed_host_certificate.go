// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ManagedHostCertificateCandidate is the certificate one identity's reviewed host
// destination should hold at a configured certificate path: the newest completed
// delivery, restore or verified installation check for that identity and target.
type ManagedHostCertificateCandidate struct {
	Path        string
	IdentityID  string
	Fingerprint string
}

// MaxManagedHostCertificateCandidates bounds one inventory report's lookup. A
// larger result fails closed at the caller: nothing is claimed.
const MaxManagedHostCertificateCandidates = 1000

// ManagedHostCertificateCandidates requires the bound agent and an exact
// configured certificate path. A same-named file on another host, or the same
// certificate copied to another path, cannot claim management, so a copy outside
// the destination stays visible as unmanaged.
func (s *Store) ManagedHostCertificateCandidates(ctx context.Context, tenantID, agentID string, paths []string) ([]ManagedHostCertificateCandidate, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var out []ManagedHostCertificateCandidate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT cert_path.path, i.id::text, c.fingerprint
			  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id=i.tenant_id
			   AND t.id::text=i.attributes->>'deployment_target_id' AND t.enabled
			  CROSS JOIN LATERAL (VALUES (t.config->>'cert_path'),
			       (t.config->>'postfix_cert_path'), (t.config->>'dovecot_cert_path'), (t.config->>'bundle_path')) cert_path(path)
			  JOIN LATERAL (
			       SELECT installed.fingerprint, installed.status FROM (
			              SELECT r.fingerprint, r.status, r.updated_at AS at, r.id::text AS tiebreak
			                FROM connector_delivery_receipts r
			                LEFT JOIN outbox job ON job.tenant_id=r.tenant_id AND job.id=r.outbox_id
			               WHERE r.tenant_id=i.tenant_id AND r.identity_id=i.id AND r.fingerprint<>''
			                 AND `+deliveryReceiptTargetID+`=t.id::text
			                 AND ((r.destination IN ('connector.deploy','endpoint.renew') AND r.status IN ('delivered','verified'))
			                   OR (r.destination='connector.rollback' AND r.status='rolled_back'))
			              UNION ALL
			              SELECT ic.fingerprint, 'installation_verified', ic.observed_at, ic.check_id::text
			                FROM installation_checks ic
			               WHERE ic.tenant_id=i.tenant_id AND ic.identity_id=i.id AND ic.target_id=t.id
			                 AND ic.status='verified'
			       ) installed
			       ORDER BY installed.at DESC, installed.tiebreak DESC LIMIT 1
			  ) delivered ON true
			  JOIN certificates c ON c.tenant_id=i.tenant_id AND c.fingerprint=delivered.fingerprint
			 WHERE i.tenant_id=$1 AND i.status NOT IN ('retired','revoked','handed_over')
			   AND t.config->>'executor'='agent' AND t.config->>'required_agent_id'=$2
			   AND cert_path.path=ANY($3::text[])
			   AND (c.status='active' OR (delivered.status='rolled_back' AND c.status='superseded'))
			 ORDER BY i.id LIMIT $4`, tenantID, agentID, paths, MaxManagedHostCertificateCandidates+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var candidate ManagedHostCertificateCandidate
			if err := rows.Scan(&candidate.Path, &candidate.IdentityID, &candidate.Fingerprint); err != nil {
				return err
			}
			out = append(out, candidate)
		}
		return rows.Err()
	})
	return out, err
}

// CertificateFingerprintsRestoredByRollback returns the certificates a completed
// rollback put back into service and no later completed delivery replaced, per
// identity and destination. Such a certificate keeps its superseded status while
// it is the one being served.
func (s *Store) CertificateFingerprintsRestoredByRollback(ctx context.Context, tenantID string) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT latest.fingerprint FROM (
			       SELECT DISTINCT ON (r.identity_id, (`+deliveryReceiptTargetID+`)) r.fingerprint, r.destination
			         FROM connector_delivery_receipts r
			         LEFT JOIN outbox job ON job.tenant_id=r.tenant_id AND job.id=r.outbox_id
			        WHERE r.tenant_id=$1 AND r.identity_id IS NOT NULL AND r.fingerprint<>''
			          AND ((r.destination IN ('connector.deploy','endpoint.renew') AND r.status IN ('delivered','verified'))
			            OR (r.destination='connector.rollback' AND r.status='rolled_back'))
			        ORDER BY r.identity_id, (`+deliveryReceiptTargetID+`), r.updated_at DESC, r.id DESC
			) latest
			 WHERE latest.destination='connector.rollback'`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var fingerprint string
			if err := rows.Scan(&fingerprint); err != nil {
				return err
			}
			out[fingerprint] = true
		}
		return rows.Err()
	})
	return out, err
}
