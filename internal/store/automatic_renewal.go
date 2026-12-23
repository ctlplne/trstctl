// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// IdentitiesRenewingCertificate returns the X.509 identities the lifecycle
// scheduler renews this certificate for, whether it has started that renewal or
// not: the same match it uses to pick renewal candidates. A trstctl-issued certificate belongs to an
// identity through its owner and name, as host renewals record it, or through
// a verified deployment or a rollback that restored it. The caller checks the
// returned attributes for an operator's rollback hold.
//
// A new certificate whose identity has a destination is on its way there, and the scheduler
// takes it over once it is installed. Before that, a certificate that lives for days raised a
// critical warning a minute after its issue. An installation that fails has notices of its own.
func (s *Store) IdentitiesRenewingCertificate(ctx context.Context, tenantID, certificateID string) ([]Identity, error) {
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT i.id::text, i.attributes
			   FROM identities i
			   JOIN certificates c ON c.tenant_id = i.tenant_id AND c.id = $2
			  WHERE i.tenant_id = $1
			    AND i.kind = 'x509_certificate'
			    AND (i.status IN ('deployed', 'renewing')
			      OR (i.status = 'issued' AND i.attributes->>'deployment_target_id' <> '' AND c.created_at > now() - interval '10 minutes'))
			    AND (c.source = 'issued' OR c.issuance_idempotency_key <> '')
			    AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
			    AND ((c.owner_id = i.owner_id AND i.name = ANY(c.sans))
			      OR EXISTS (SELECT 1 FROM connector_delivery_receipts served
			        WHERE served.tenant_id = i.tenant_id AND served.identity_id = i.id
			          AND served.fingerprint = c.fingerprint
			          AND ((served.destination = 'connector.rollback' AND served.status = 'rolled_back')
			            OR (served.destination = 'connector.deploy' AND served.status = 'verified'))))
			  ORDER BY 1`,
			tenantID, certificateID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ident Identity
			var attrs []byte
			if err := rows.Scan(&ident.ID, &attrs); err != nil {
				return err
			}
			ident.TenantID = tenantID
			ident.Attributes = json.RawMessage(attrs)
			out = append(out, ident)
		}
		return rows.Err()
	})
	return out, err
}
