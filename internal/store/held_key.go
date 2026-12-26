// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/servedstatus"
)

// TargetDelivered reports whether an agent or connector has put a certificate at this
// destination, so that the files there are ones trstctl wrote.
func (s *Store) TargetDelivered(ctx context.Context, tenantID, targetID string) (bool, error) {
	var delivered bool
	err := s.tenantQueryRow(ctx, tenantID, `SELECT EXISTS (SELECT 1 FROM connector_delivery_receipts
		 WHERE tenant_id = $1 AND bound_target_id = $2::uuid AND status = ANY($3::text[]))`,
		[]any{tenantID, targetID, []string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified, servedstatus.ConnectorVerifyFailed}},
		func(row pgx.Row) error { return row.Scan(&delivered) })
	return delivered, err
}

// maxIssuerCertificates bounds how many certificates of one name are tried as an issuer.
const maxIssuerCertificates = 50

// CertificatesNamed returns the recorded bytes of the certificates with one subject that
// the control plane read itself or a person imported. A host agent's report carries no
// certificate bytes; a network scan records whatever a listener shows, so it is left out.
func (s *Store) CertificatesNamed(ctx context.Context, tenantID, subject string) ([][]byte, error) {
	var out [][]byte
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT CASE WHEN octet_length(certificate_der) > 0 THEN certificate_der ELSE certificate_pem END
			  FROM certificates
			 WHERE tenant_id = $1 AND subject = $2 AND source NOT LIKE 'discovery:%'
			   AND (octet_length(certificate_der) > 0 OR octet_length(certificate_pem) > 0)
			 ORDER BY id LIMIT $3`, tenantID, subject, maxIssuerCertificates)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			out = append(out, raw)
		}
		return rows.Err()
	})
	return out, err
}
