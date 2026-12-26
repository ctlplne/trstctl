// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"strings"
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

// ListCertificatePlaces returns the places that hold the certificate now, newest
// first, and how many there are beyond the first ones listed. A scanned place shows
// what its last reading found (currentSightingsSQL), so the list and the status of
// the certificate follow one rule; a place that nothing read since stays, with the
// time when it was last seen. A finding that a person closed as remediated is out
// until a later scan sees it again. A place that a scan and an endpoint check both
// know is listed once, as the endpoint.
func (s *Store) ListCertificatePlaces(ctx context.Context, tenantID, fingerprint string) ([]CertificatePlace, int, error) {
	var out []CertificatePlace
	total := 0
	bothCases := []string{strings.ToLower(fingerprint), strings.ToUpper(fingerprint)}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH read AS MATERIALIZED (
			       SELECT df.id, df.kind, df.ref
			         FROM discovery_findings df
			        WHERE df.tenant_id = $1 AND df.kind = 'x509_certificate' AND df.fingerprint = ANY($3::text[])
			          AND `+notClosedByPersonSQL+`),
			     `+currentSightingsSQL+`,
			     places AS (
			       SELECT 'discovery' AS origin, f.ref AS address, COALESCE(src.name, '') AS server, f.last_seen_at AS seen_at,
			              f.managed_identity_id IS NOT NULL OR f.triage_status = 'managed' AS managed
			         FROM shown f
			         LEFT JOIN discovery_sources src ON src.tenant_id = $1 AND src.id = f.source_id
			        WHERE NOT EXISTS (SELECT 1 FROM endpoint_verifications known WHERE known.tenant_id = $1
			               AND known.observed_fingerprint = $2 AND known.reached AND lower(known.address) = lower(f.ref))
			       UNION ALL
			       SELECT 'verified', v.address, COALESCE(t.name, ''), v.last_checked_at, true
			         FROM (SELECT DISTINCT ON (endpoint_id) endpoint_id, address, last_checked_at
			                 FROM endpoint_verifications
			                WHERE tenant_id = $1 AND observed_fingerprint = $2 AND reached
			                ORDER BY endpoint_id, last_checked_at DESC) v
			         LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = v.endpoint_id)
			SELECT origin, address, server, seen_at, managed, count(*) OVER () FROM places
			 ORDER BY seen_at DESC, address
			 LIMIT $4`, tenantID, fingerprint, bothCases, maxCertificatePlaces)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificatePlace, error) {
			var p CertificatePlace
			err := row.Scan(&p.Source, &p.Address, &p.Server, &p.SeenAt, &p.Managed, &total)
			return p, err
		})
		return err
	})
	return out, total - len(out), err
}
