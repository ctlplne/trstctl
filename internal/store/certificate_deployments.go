// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificateDeployment is a destination that trstctl put a certificate on.
type CertificateDeployment struct {
	Connector string
	Target    string
	// Verified says that the destination was seen presenting the certificate after the
	// delivery.
	Verified bool
	At       time.Time
	// Now is what the destination holds since; see RevocationDelivery.Now.
	Now string
}

// ListCertificateDeployments returns the destinations that a certificate was delivered to,
// the newest delivery first.
func (s *Store) ListCertificateDeployments(ctx context.Context, tenantID, fingerprint string) ([]CertificateDeployment, error) {
	var out []CertificateDeployment
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.connector, d.target, d.verified, d.at, l.status, l.fingerprint
			  FROM (SELECT connector, target, bool_or(status = 'verified') AS verified, max(updated_at) AS at
			          FROM connector_delivery_receipts
			         WHERE tenant_id = $1 AND fingerprint = $2
			           AND destination IN ('connector.deploy', 'endpoint.renew') AND status IN ('delivered', 'verified')
			         GROUP BY connector, target) d
			  CROSS JOIN LATERAL (SELECT x.status, x.fingerprint FROM connector_delivery_receipts x
			         WHERE x.tenant_id = $1 AND x.connector = d.connector AND x.target = d.target
			           AND (x.fingerprint = $2 OR x.status IN ('delivered', 'verified', 'rolled_back'))
			         ORDER BY x.updated_at DESC, x.id DESC LIMIT 1) l
			 ORDER BY d.at DESC, d.target LIMIT 100`, tenantID, fingerprint)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificateDeployment, error) {
			var d CertificateDeployment
			var latest RevocationDelivery
			err := row.Scan(&d.Connector, &d.Target, &d.Verified, &d.At, &latest.LatestStatus, &latest.LatestPrint)
			d.Now = latest.Now(fingerprint)
			return d, err
		})
		return err
	})
	return out, err
}
