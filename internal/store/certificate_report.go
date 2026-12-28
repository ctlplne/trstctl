// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// maxCertificateReportRows bounds one report, which is held in memory.
const maxCertificateReportRows = 100_000

// ErrCertificateReportTooLarge says that a report would leave certificates out. A list that ends
// early without saying so is worse than none.
var ErrCertificateReportTooLarge = errors.New("more than 100,000 certificates are in use, which is more than one list holds: read them in pages with trstctl-cli certificates list --status active --all")

// CertificateReportRow is one certificate in use, with every place that serves it.
type CertificateReportRow struct {
	Name   string
	Owner  string
	State  string
	Issuer string
	Serial string
	Ends   *time.Time
	// LastRenewal is when trstctl recorded the certificate as the renewal of another. It is empty
	// for one that was never renewed or that was only found.
	LastRenewal *time.Time
	Places      []string
}

// CertificateReport lists the certificates that are in use at time now, one row for each
// certificate: the active ones that no scan has lost and that are no trust anchor, and a revoked
// one that a site still serves. A site that is closed or whose last check is older than
// maxCheckAge does not serve anything.
func (s *Store) CertificateReport(ctx context.Context, tenantID string, now time.Time, maxCheckAge time.Duration) ([]CertificateReportRow, error) {
	var out []CertificateReportRow
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH served AS (
			  SELECT v.observed_fingerprint AS fingerprint, array_agg(DISTINCT v.address ORDER BY v.address) AS places
			    FROM endpoint_verifications v
			   WHERE v.tenant_id = $1 AND v.reached AND v.mismatch = '' AND v.observed_fingerprint <> ''
			     AND v.last_checked_at >= $2::timestamptz - $3::interval
			     AND NOT (EXISTS (SELECT 1 FROM identities i WHERE i.tenant_id = $1 AND i.status IN ('retired','handed_over')
			                       AND i.attributes->>'deployment_target_id' = v.endpoint_id)
			              AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.tenant_id = $1 AND i.status NOT IN ('retired','handed_over')
			                       AND i.attributes->>'deployment_target_id' = v.endpoint_id))
			   GROUP BY 1)
			SELECT coalesce(c.sans[1], c.subject), coalesce(o.name, 'nobody'),
			       CASE WHEN c.status = 'revoked' THEN 'revoked, still served' WHEN c.not_after < $2 THEN 'expired, still served' ELSE 'active' END,
			       c.issuer, c.serial, c.not_after, CASE WHEN c.replaces_id IS NOT NULL THEN c.created_at END,
			       coalesce(served.places, '{}')
			  FROM certificates c
			  LEFT JOIN owners o ON o.tenant_id = c.tenant_id AND o.id = c.owner_id
			  LEFT JOIN served ON served.fingerprint = c.fingerprint
			 WHERE c.tenant_id = $1
			   AND (c.status = 'active' AND (c.not_after IS NULL OR c.not_after >= $2 OR served.fingerprint IS NOT NULL)
			        OR c.status = 'revoked' AND served.fingerprint IS NOT NULL
			        -- A rollback put a replaced certificate back into service.
			        OR c.fingerprint = ANY(ARRAY(SELECT r.fingerprint FROM connector_delivery_receipts r
			             WHERE r.tenant_id = $1 AND r.destination = 'connector.rollback' AND r.status = 'rolled_back'))
			           AND `+servedThoughReplacedSQL+`)
			 ORDER BY 1, c.id LIMIT $4`, tenantID, now.UTC(), maxCheckAge, maxCertificateReportRows+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificateReportRow, error) {
			var r CertificateReportRow
			err := row.Scan(&r.Name, &r.Owner, &r.State, &r.Issuer, &r.Serial, &r.Ends, &r.LastRenewal, &r.Places)
			return r, err
		})
		return err
	})
	if len(out) > maxCertificateReportRows {
		return nil, ErrCertificateReportTooLarge
	}
	return out, err
}
