// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// GraphCertificate holds the inventory fields used to build credential nodes
// and their relationships. Full issuance responses and PEM chains stay in storage.
type GraphCertificate struct {
	ID, Subject, Fingerprint, Issuer, Serial, Status     string
	OwnerID                                              *string
	DeploymentLocation                                   string
	KeyOrigin, KeyStorage, KeyExportable, KeyGeneratedBy string
	NotAfter                                             *time.Time
	BrokerIssuance                                       *BrokerIssuance
	CertificateDER                                       []byte
}

// GraphCertificatesPage walks the same ordered inventory as ListCertificatesPage.
// Encoded certificates are needed only to match a stored private key's public
// key. Broker records are needed only for the caller's access graph.
func (s *Store) GraphCertificatesPage(ctx context.Context, tenantID, after string, limit int, includeDER, includeAccess bool) ([]GraphCertificate, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("store: graph certificate page requires a limit from 1 to 1000")
	}
	var page []GraphCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, subject, fingerprint, issuer, serial, status, owner_id::text,
			deployment_location, key_origin, key_storage, key_exportable, key_generated_by, not_after,
			CASE WHEN $4 THEN certificate_der END, CASE WHEN $5 THEN broker_issuance END
			FROM certificates WHERE tenant_id = $1 AND id > $2 ORDER BY certificates.id LIMIT $3`,
			tenantID, after, limit, includeDER, includeAccess)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c GraphCertificate
			if err := rows.Scan(&c.ID, &c.Subject, &c.Fingerprint, &c.Issuer, &c.Serial, &c.Status, &c.OwnerID,
				&c.DeploymentLocation, &c.KeyOrigin, &c.KeyStorage, &c.KeyExportable, &c.KeyGeneratedBy,
				&c.NotAfter, &c.CertificateDER, &c.BrokerIssuance); err != nil {
				return err
			}
			page = append(page, c)
		}
		return rows.Err()
	})
	return page, err
}
