// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ServerCertificateSighting is a certificate that was seen at a server.
type ServerCertificateSighting struct {
	Address     string
	Fingerprint string
	Names       []string
}

// ListServerCertificateSightings returns, for each address at which a TLS scan
// or an endpoint check saw a certificate, the newest one seen there.
func (s *Store) ListServerCertificateSightings(ctx context.Context, tenantID string, limit int) ([]ServerCertificateSighting, error) {
	var out []ServerCertificateSighting
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`WITH seen AS (
			   SELECT ref AS address, fingerprint, last_seen_at AS at
			     FROM discovery_findings
			    WHERE tenant_id = $1::uuid AND kind = 'x509_certificate' AND fingerprint <> ''
			   UNION ALL
			   SELECT address, observed_fingerprint, last_checked_at
			     FROM endpoint_verifications
			    WHERE tenant_id = $1::uuid AND reached AND observed_fingerprint <> ''
			 ), newest AS (
			   SELECT DISTINCT ON (address) address, fingerprint FROM seen ORDER BY address, at DESC
			 )
			 SELECT n.address, n.fingerprint, COALESCE(c.sans, '{}')
			   FROM newest n
			   LEFT JOIN certificates c ON c.tenant_id = $1::uuid AND c.fingerprint = n.fingerprint
			  ORDER BY n.address
			  LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sighting ServerCertificateSighting
			if err := rows.Scan(&sighting.Address, &sighting.Fingerprint, &sighting.Names); err != nil {
				return err
			}
			out = append(out, sighting)
		}
		return rows.Err()
	})
	return out, err
}

// InspectionHolder is a firewall that also holds a certificate, as the newest
// successful run of its inspection source found it.
type InspectionHolder struct {
	SourceID   string
	Metadata   json.RawMessage
	ObservedAt time.Time
}

// ListInspectionHolders returns the firewall rules that hold the certificate.
func (s *Store) ListInspectionHolders(ctx context.Context, tenantID, fingerprint, kind string) ([]InspectionHolder, error) {
	var out []InspectionHolder
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT source_id::text, metadata, last_seen_at
			   FROM discovery_findings
			  WHERE tenant_id = $1::uuid AND kind = $2 AND fingerprint = $3
			    AND run_id = ANY(ARRAY(
			          SELECT DISTINCT ON (source_id) id
			            FROM discovery_runs
			           WHERE tenant_id = $1::uuid AND status IN ('succeeded', 'succeeded_with_warnings')
			           ORDER BY source_id, completed_at DESC))
			  ORDER BY ref
			  LIMIT 200`, tenantID, kind, fingerprint)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var holder InspectionHolder
			if err := rows.Scan(&holder.SourceID, &holder.Metadata, &holder.ObservedAt); err != nil {
				return err
			}
			out = append(out, holder)
		}
		return rows.Err()
	})
	return out, err
}
