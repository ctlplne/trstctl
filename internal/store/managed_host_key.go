// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ManagedHostKeyCandidate is public certificate material for the newest
// completed delivery to one identity's reviewed host target. The caller must
// independently compare its SPKI with the key reported by the signed agent.
type ManagedHostKeyCandidate struct {
	Path           string
	IdentityID     string
	Fingerprint    string
	CertificateDER []byte
}

const MaxManagedHostKeyCandidates = 1000

// ManagedHostKeyCandidates requires the bound agent and exact configured key
// path. A same-named file on another host or an arbitrary certificate with the
// same public key cannot claim management. A bounded result protects inventory
// admission; hitting the bound fails closed at the caller.
func (s *Store) ManagedHostKeyCandidates(ctx context.Context, tenantID, agentID string, paths []string) ([]ManagedHostKeyCandidate, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var out []ManagedHostKeyCandidate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT key_path.path, i.id::text, c.fingerprint, c.certificate_der
			  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id=i.tenant_id
			   AND t.id::text=i.attributes->>'deployment_target_id' AND t.enabled
			  CROSS JOIN LATERAL (VALUES (t.config->>'key_path'),
			       (t.config->>'postfix_key_path'), (t.config->>'dovecot_key_path')) key_path(path)
			  JOIN LATERAL (
			       SELECT r.fingerprint, r.status FROM connector_delivery_receipts r
			       LEFT JOIN outbox job ON job.tenant_id=r.tenant_id AND job.id=r.outbox_id
			       WHERE r.tenant_id=i.tenant_id AND r.identity_id=i.id AND r.fingerprint<>''
			         AND `+deliveryReceiptTargetID+`=t.id::text
			         AND ((r.destination IN ('connector.deploy','endpoint.renew') AND r.status IN ('delivered','verified'))
			           OR (r.destination='connector.rollback' AND r.status='rolled_back'))
			       ORDER BY r.updated_at DESC, r.id DESC LIMIT 1
			  ) delivered ON true
			  JOIN certificates c ON c.tenant_id=i.tenant_id AND c.fingerprint=delivered.fingerprint
			 WHERE i.tenant_id=$1 AND i.status NOT IN ('retired','revoked','handed_over')
			   AND t.config->>'executor'='agent' AND t.config->>'required_agent_id'=$2
			   AND key_path.path=ANY($3::text[]) AND octet_length(c.certificate_der)>0
			   AND (c.status='active' OR (delivered.status='rolled_back' AND c.status='superseded'))
			 ORDER BY i.id LIMIT $4`, tenantID, agentID, paths, MaxManagedHostKeyCandidates+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var candidate ManagedHostKeyCandidate
			if err := rows.Scan(&candidate.Path, &candidate.IdentityID, &candidate.Fingerprint, &candidate.CertificateDER); err != nil {
				return err
			}
			out = append(out, candidate)
		}
		return rows.Err()
	})
	return out, err
}
