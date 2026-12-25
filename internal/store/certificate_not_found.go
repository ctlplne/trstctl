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

// CertificatePresence is what a finished scan showed about certificates that the inventory holds,
// by fingerprint.
type CertificatePresence struct {
	// NotFound are active certificates that a scan alone knows and that no complete scan of any
	// place where they were found lists any more.
	NotFound []string
	// Replaced are the part of those that trstctl itself replaced at their place: the file where a scan
	// found each now holds a certificate that trstctl issued and installed there. The temporary
	// certificate that a new web server needs before its first real one is such a certificate. It is
	// history, not a gap, so the inventory calls it superseded and not not found.
	Replaced []string
	// InUse are certificates that were not found, seen anywhere by the run, and roots of a trust
	// store that a network scan met at an address, because a server that presents one uses it.
	InUse []string
}

// CertificatePresenceAfterRunTx compares the inventory with the findings of a run that has ended.
// That a certificate is gone needs the proof that the findings list uses (filesystemAbsenceJoins):
// the same agent scanned the same directories to the end. A copy in a place that nothing proves
// gone, such as a network endpoint, keeps the certificate active. It only reads: the caller
// records a change as an event of its own (projections.EventCertificatePresenceChanged).
func (s *Store) CertificatePresenceAfterRunTx(ctx context.Context, tx pgx.Tx, tenantID, runID string) (CertificatePresence, error) {
	var out CertificatePresence
	if tenantID == "" || runID == "" {
		return out, fmt.Errorf("store: certificate presence requires tenant and run")
	}
	// The sets are read once and joined by value: a lookup per certificate would read the findings again for each.
	err := tx.QueryRow(ctx, `
		WITH ended AS MATERIALIZED (
		       SELECT r.source_id, r.status = 'succeeded' AND r.target_results->0->>'kind' = 'filesystem' AS complete
		         FROM discovery_runs r WHERE r.tenant_id = $1 AND r.id = $2::uuid AND r.completed_at IS NOT NULL AND NOT r.dry_run),
		     listed AS MATERIALIZED (
		       SELECT DISTINCT lower(f.fingerprint) AS fingerprint FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND f.run_id <> $2::uuid
		          AND f.source_id = (SELECT source_id FROM ended WHERE complete)),
		     still_listed AS MATERIALIZED (
		       SELECT DISTINCT lower(df.fingerprint) AS fingerprint FROM discovery_findings df `+filesystemAbsenceJoins+`
		        WHERE df.tenant_id = $1 AND df.kind = 'x509_certificate' AND absent.completed_at IS NULL
		          AND lower(df.fingerprint) IN (SELECT fingerprint FROM listed)),
		     gone AS MATERIALIZED (
		       SELECT c.fingerprint, `+replacedAtItsPlaceSQL+` AS replaced FROM certificates c
		        WHERE c.tenant_id = $1 AND `+foundByScanOnlySQL+`
		          AND c.fingerprint IN (SELECT fingerprint FROM listed)
		          AND c.fingerprint NOT IN (SELECT fingerprint FROM still_listed)),
		     met AS MATERIALIZED (
		       SELECT lower(f.fingerprint) AS fingerprint, bool_or(f.provenance LIKE 'network%') AS served FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND f.run_id = $2::uuid
		          AND f.source_id = (SELECT source_id FROM ended)
		        GROUP BY 1)
		SELECT coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM gone c WHERE NOT c.replaced), '{}'),
		       coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM gone c WHERE c.replaced), '{}'),
		       coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM certificates c JOIN met ON met.fingerprint = c.fingerprint
		                  WHERE c.tenant_id = $1
		                    AND (c.status = '`+CertificateNotFound+`' OR c.status = '`+CertificateTrustAnchor+`' AND met.served)), '{}')`,
		tenantID, runID).Scan(&out.NotFound, &out.Replaced, &out.InUse)
	if err != nil {
		return CertificatePresence{}, fmt.Errorf("store: certificate presence after a scan: %w", err)
	}
	return out, nil
}

// replacedAtItsPlaceSQL holds for a certificate c that a scan found in a file where trstctl has since
// installed a certificate that it issued, for the endpoint of a live identity.
const replacedAtItsPlaceSQL = `EXISTS (
	SELECT 1 FROM discovery_findings old
	  JOIN deployment_targets t ON t.tenant_id = old.tenant_id AND btrim(t.config->>'cert_path') = btrim(old.ref)
	  JOIN identities i ON i.tenant_id = t.tenant_id AND t.id::text = i.attributes->>'deployment_target_id' AND i.status NOT IN ('revoked', 'retired')
	  JOIN connector_delivery_receipts d ON d.tenant_id = i.tenant_id AND d.identity_id = i.id
	  JOIN certificates n ON n.tenant_id = d.tenant_id AND n.fingerprint = d.fingerprint
	 WHERE old.tenant_id = c.tenant_id AND old.kind = 'x509_certificate' AND lower(old.fingerprint) = c.fingerprint
	   AND d.destination = 'connector.deploy' AND d.status IN ('delivered', 'verified')
	   AND n.issuance_idempotency_key <> '' AND n.fingerprint <> c.fingerprint AND n.status <> 'revoked')`

// foundByScanOnlySQL holds for an active certificate c that nothing but a scan told us about.
const foundByScanOnlySQL = `c.status = 'active' AND c.issuance_idempotency_key = '' AND (c.source LIKE 'discovery:%' OR c.source LIKE 'host-adopted:%')`

// ApplyCertificatePresenceTx records what a finished scan showed. A certificate that was revoked,
// replaced or issued by trstctl in the meantime keeps its state.
func (s *Store) ApplyCertificatePresenceTx(ctx context.Context, tx pgx.Tx, tenantID string, notFound, replaced, inUse []string) error {
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = '`+CertificateNotFound+`'
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[]) AND `+foundByScanOnlySQL, tenantID, notFound); err != nil {
		return fmt.Errorf("store: certificates no longer found: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = 'superseded'
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[]) AND `+foundByScanOnlySQL, tenantID, replaced); err != nil {
		return fmt.Errorf("store: certificates replaced at their place: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = 'active'
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[]) AND c.status IN ('`+CertificateNotFound+`', '`+CertificateTrustAnchor+`')`, tenantID, inUse); err != nil {
		return fmt.Errorf("store: certificates in use again: %w", err)
	}
	return nil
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
