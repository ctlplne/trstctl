// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// DeployedIdentitiesServingCertificate returns the deployed X.509 identities
// whose verified deployment serves the certificate with this fingerprint. The
// lifecycle scheduler renews those itself unless an operator rollback holds
// them, which the caller checks from the returned attributes.
func (s *Store) DeployedIdentitiesServingCertificate(ctx context.Context, tenantID, fingerprint string) ([]Identity, error) {
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT i.id::text, i.attributes
			   FROM connector_delivery_receipts r
			   JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
			  WHERE r.tenant_id = $1 AND r.fingerprint = $2
			    AND r.destination = 'connector.deploy' AND r.status = 'verified'
			    AND i.kind = 'x509_certificate' AND i.status = 'deployed'
			  ORDER BY 1`,
			tenantID, fingerprint)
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
