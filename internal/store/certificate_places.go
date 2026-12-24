// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// maxCertificatePlaces bounds the places one certificate page lists.
const maxCertificatePlaces = 50

// CertificatePlace is one place that serves a certificate: a discovery finding
// with the certificate's fingerprint, or an endpoint where trstctl verified it.
type CertificatePlace struct {
	// Source is "discovery" for a finding and "verified" for an endpoint check.
	Source  string
	Address string
	// Server names the discovery source or the deployment target.
	Server  string
	SeenAt  time.Time
	Managed bool
}

// ListCertificatePlaces returns the open findings that carry the fingerprint and the
// endpoints that last served it cleanly, newest first. A place that both know is listed once,
// as the endpoint. A finding that a later scan closed no longer serves the certificate.
func (s *Store) ListCertificatePlaces(ctx context.Context, tenantID, fingerprint string) ([]CertificatePlace, error) {
	var out []CertificatePlace
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT 'discovery', f.ref, COALESCE(src.name, ''), f.last_seen_at,
			       f.managed_identity_id IS NOT NULL OR f.triage_status = 'managed'
			  FROM discovery_findings f
			  LEFT JOIN discovery_sources src ON src.tenant_id = f.tenant_id AND src.id = f.source_id
			 WHERE f.tenant_id = $1 AND f.fingerprint = $2 AND f.kind = 'x509_certificate' AND f.triage_status <> 'remediated'
			   AND NOT EXISTS (SELECT 1 FROM endpoint_verifications known WHERE known.tenant_id = $1
			         AND known.observed_fingerprint = $2 AND known.reached AND known.mismatch = '' AND lower(known.address) = lower(f.ref))
			UNION ALL
			SELECT 'verified', v.address, COALESCE(t.name, ''), v.last_checked_at, true
			  FROM (SELECT DISTINCT ON (endpoint_id) endpoint_id, address, last_checked_at
			          FROM endpoint_verifications
			         WHERE tenant_id = $1 AND observed_fingerprint = $2 AND reached AND mismatch = ''
			         ORDER BY endpoint_id, last_checked_at DESC) v
			  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = v.endpoint_id
			 ORDER BY 4 DESC, 2
			 LIMIT $3`, tenantID, fingerprint, maxCertificatePlaces)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificatePlace, error) {
			var p CertificatePlace
			err := row.Scan(&p.Source, &p.Address, &p.Server, &p.SeenAt, &p.Managed)
			return p, err
		})
		return err
	})
	return out, err
}
