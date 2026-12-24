// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificateNotFound is the status of a certificate that only a scan knew and that no scan finds
// any more. It is out of every count of active certificates; a scan that lists it again makes it
// active, and its history stays.
const CertificateNotFound = "not_found"

// CertificateTrustAnchor is the status of a certificate that is known from a host's trust store
// only. It is a root that the host trusts, not a certificate in use, so it is in no count of
// active, expiring, expired or unowned certificates and raises no alert. A network scan that meets
// it at an address makes it active: a self-signed certificate can be both.
const CertificateTrustAnchor = "trust_anchor"

// TrustStoreCertificateSource is the source of the certificates that an agent reads from the
// trust stores of its host.
const TrustStoreCertificateSource = "discovery:agent:trust-store"

// RetireCertificatesNoLongerFoundTx marks as not found the certificates that a scan alone knows and
// that a complete later scan of every place where they were found no longer lists, for the run that
// just completed. The proof is the one the findings list uses (filesystemAbsenceJoins): the same
// agent scanned the same directories to the end. A copy in a place that nothing proves gone, such
// as a network endpoint, keeps the certificate active. It is a function of the run events and the
// findings that exist, so a replay converges.
func (s *Store) RetireCertificatesNoLongerFoundTx(ctx context.Context, tx pgx.Tx, tenantID, runID string) (int64, error) {
	if tenantID == "" || runID == "" {
		return 0, fmt.Errorf("store: retire certificates no longer found requires tenant and run")
	}
	// Both sets are read once and joined by value: a lookup per certificate would read the findings again for each.
	tag, err := tx.Exec(ctx, `
		WITH listed AS MATERIALIZED (
		       SELECT DISTINCT lower(f.fingerprint) AS fingerprint FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND f.run_id <> $2::uuid
		          AND f.source_id = (SELECT r.source_id FROM discovery_runs r WHERE r.tenant_id = $1 AND r.id = $2::uuid
		                              AND r.status = 'succeeded' AND r.target_results->0->>'kind' = 'filesystem')),
		     still_listed AS MATERIALIZED (
		       SELECT DISTINCT lower(df.fingerprint) AS fingerprint FROM discovery_findings df `+filesystemAbsenceJoins+`
		        WHERE df.tenant_id = $1 AND df.kind = 'x509_certificate' AND absent.completed_at IS NULL
		          AND lower(df.fingerprint) IN (SELECT fingerprint FROM listed))
		UPDATE certificates c SET status = '`+CertificateNotFound+`'
		 WHERE c.tenant_id = $1 AND c.status = 'active' AND c.issuance_idempotency_key = ''
		   AND (c.source LIKE 'discovery:%' OR c.source LIKE 'host-adopted:%')
		   AND c.fingerprint IN (SELECT fingerprint FROM listed)
		   AND c.fingerprint NOT IN (SELECT fingerprint FROM still_listed)`,
		tenantID, runID)
	if err != nil {
		return 0, fmt.Errorf("store: retire certificates no longer found: %w", err)
	}
	return tag.RowsAffected(), nil
}

// CertificateLastSeen says where and when a scan last listed a certificate.
type CertificateLastSeen struct {
	Place string
	At    time.Time
}

// CertificatesLastSeen returns, for each fingerprint that a scan listed, the place and time of its
// newest sighting.
func (s *Store) CertificatesLastSeen(ctx context.Context, tenantID string, fingerprints []string) (map[string]CertificateLastSeen, error) {
	out := make(map[string]CertificateLastSeen, len(fingerprints))
	if len(fingerprints) == 0 {
		return out, nil
	}
	lowered := make([]string, 0, 2*len(fingerprints))
	for _, fingerprint := range fingerprints {
		lowered = append(lowered, strings.ToLower(fingerprint), strings.ToUpper(fingerprint))
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (lower(fingerprint)) lower(fingerprint), ref, last_seen_at
			  FROM discovery_findings
			 WHERE tenant_id = $1 AND kind = 'x509_certificate' AND fingerprint = ANY($2::text[])
			 ORDER BY lower(fingerprint), last_seen_at DESC, ref`, tenantID, lowered)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var fingerprint string
			var seen CertificateLastSeen
			if err := rows.Scan(&fingerprint, &seen.Place, &seen.At); err != nil {
				return err
			}
			out[fingerprint] = seen
		}
		return rows.Err()
	})
	return out, err
}

// certificateSeenInUseTx makes a certificate active again when the finding of the event is the
// sighting that its source holds now: one that was not found, seen anywhere, and a root of a trust
// store that a network scan met at an address, because a server that presents it uses it. A
// redelivered older sighting has been moved on to a later run and changes nothing.
func (s *Store) certificateSeenInUseTx(ctx context.Context, tx pgx.Tx, f DiscoveryFinding) error {
	_, err := tx.Exec(ctx, `
		UPDATE certificates c SET status = 'active'
		 WHERE c.tenant_id = $1 AND c.fingerprint = lower($2::text)
		   AND (c.status = '`+CertificateNotFound+`' OR c.status = '`+CertificateTrustAnchor+`' AND $4::text LIKE 'network%')
		   AND EXISTS (SELECT 1 FROM discovery_findings df WHERE df.tenant_id = $1 AND df.kind = 'x509_certificate'
		                  AND lower(df.fingerprint) = c.fingerprint AND df.run_id = $3::uuid)`,
		f.TenantID, f.Fingerprint, f.RunID, f.Provenance)
	if err != nil {
		return fmt.Errorf("store: certificate seen in use: %w", err)
	}
	return nil
}
