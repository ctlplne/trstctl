// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"slices"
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
	// InUse are certificates that were not found, or replaced at an address, and that the run met
	// again anywhere, and roots of a trust store that a network scan met at an address, because a
	// server that presents one uses it.
	InUse []string
	// ReplacedByScan are active certificates that a scan alone knew, whose address the run read
	// again and found another certificate at, and that no other place shows. The run may have ended
	// partial: one unreadable target does not change what a readable one showed.
	ReplacedByScan []CertificateReplacedByScan
}

// CertificateReplacedByScan says that a scan read the certificate By at Address, where the
// certificate Fingerprint was read before.
type CertificateReplacedByScan struct {
	Fingerprint string `json:"fingerprint"`
	Address     string `json:"address"`
	By          string `json:"by"`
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
		       SELECT lower(f.fingerprint) AS fingerprint, bool_or(`+addressReadSQL("f")+`) AS served FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND f.run_id = $2::uuid
		          AND f.source_id = (SELECT source_id FROM ended)
		        GROUP BY 1)
		SELECT coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM gone c WHERE NOT c.replaced), '{}'),
		       coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM gone c WHERE c.replaced), '{}'),
		       coalesce((SELECT array_agg(c.fingerprint ORDER BY c.fingerprint) FROM certificates c JOIN met ON met.fingerprint = c.fingerprint
		                  WHERE c.tenant_id = $1
		                    AND (c.status = '`+CertificateNotFound+`' OR c.status = '`+CertificateTrustAnchor+`' AND met.served OR `+replacedByScanSQL+`)), '{}')`,
		tenantID, runID).Scan(&out.NotFound, &out.Replaced, &out.InUse)
	if err != nil {
		return CertificatePresence{}, fmt.Errorf("store: certificate presence after a scan: %w", err)
	}
	if out.ReplacedByScan, err = s.certificatesReplacedByScanTx(ctx, tx, tenantID, runID, out); err != nil {
		return CertificatePresence{}, err
	}
	return out, nil
}

// addressReadSQL holds for a finding alias that is a reading of a network address: a scan of
// the network made it, under a source of that kind. A host's own report says what is on the
// host, and it cannot say what an address serves, whatever provenance it gives. $1 is the tenant.
func addressReadSQL(alias string) string {
	return "(" + alias + ".provenance LIKE 'network%' AND " + alias + ".source_id IN " +
		"(SELECT s.id FROM discovery_sources s WHERE s.tenant_id = $1 AND s.kind = 'network'))"
}

// scanPlaceSQL names the place that finding alias describes: for a network read the network and
// the address, whichever source read it, and otherwise the source and what it read.
func scanPlaceSQL(alias string) string {
	return "(CASE WHEN " + addressReadSQL(alias) + " THEN " + alias + ".provenance ELSE " + alias + ".source_id::text || ' ' || " + alias + ".ref END)"
}

// currentSightingsSQL turns the findings in "read" into "shown": those that their place
// holds now. A place shows what its last reading found, and a file or key that a complete
// scan no longer lists shows nothing (filesystemAbsenceJoins). "read" names id, kind and
// ref, $1 is the tenant, and "shown" has the columns of discovery_findings.
//
// The findings of a place are ranked in one pass, and "read" is consulted by hashed lookups
// only: a join of the two would be planned as a loop over both right after a large scan,
// before the table's statistics know about it.
var currentSightingsSQL = `ranked AS MATERIALIZED (
		       SELECT f.*, f.id IN (SELECT id FROM read) AS wanted,
		              first_value(f.run_id) OVER (PARTITION BY f.kind, ` + scanPlaceSQL("f") + ` ORDER BY f.last_seen_at DESC, f.id DESC) AS newest_run
		         FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND (f.kind IN (SELECT kind FROM read)) IS TRUE AND (f.ref IN (SELECT ref FROM read)) IS TRUE),
		     shown AS MATERIALIZED (
		       SELECT df.* FROM ranked df ` + filesystemAbsenceJoins + `
		        WHERE df.wanted AND df.run_id = df.newest_run AND absent.completed_at IS NULL)`

// notClosedByPersonSQL leaves out a finding df that somebody closed as remediated, until a
// later scan sees it there again.
const notClosedByPersonSQL = `(df.triage_status <> 'remediated' OR df.last_seen_at > df.triaged_at)`

// SupersededSightings names the findings among ids whose place a later reading showed to
// hold something else.
func (s *Store) SupersededSightings(ctx context.Context, tenantID string, ids []string) (map[string]bool, error) {
	out := make(map[string]bool)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
		WITH read AS MATERIALIZED (
		       SELECT df.id, df.kind, df.ref FROM discovery_findings df
		        WHERE df.tenant_id = $1 AND df.id = ANY($2::uuid[]) AND df.kind IN ('x509_certificate', 'private_key')),
		     `+currentSightingsSQL+`,
		     superseded AS (SELECT id FROM read WHERE id NOT IN (SELECT id FROM shown))
		SELECT id::text FROM superseded`, tenantID, ids)
		if err != nil {
			return err
		}
		var id string
		_, err = pgx.ForEachRow(rows, []any{&id}, func() error {
			out[id] = true
			return nil
		})
		return err
	})
	return out, err
}

// certificatesReplacedByScanTx finds the certificates that a network scan showed replaced: the
// run was the last to read an address, and it read another certificate there than the same source
// did before. A certificate that some other place still shows stays as it is: a run that reached
// one of ten servers says nothing about the other nine.
func (s *Store) certificatesReplacedByScanTx(ctx context.Context, tx pgx.Tx, tenantID, runID string, decided CertificatePresence) ([]CertificateReplacedByScan, error) {
	rows, err := tx.Query(ctx, `
		WITH ended AS MATERIALIZED (
		       SELECT r.id, r.source_id FROM discovery_runs r
		        WHERE r.tenant_id = $1 AND r.id = $2::uuid AND r.completed_at IS NOT NULL AND NOT r.dry_run),
		     latest AS MATERIALIZED (
		       SELECT DISTINCT ON (f.ref) f.ref, lower(f.fingerprint) AS fingerprint, f.run_id
		         FROM discovery_findings f JOIN ended ON f.source_id = ended.source_id
		        WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND `+addressReadSQL("f")+`
		        ORDER BY f.ref, f.last_seen_at DESC, f.id DESC),
		     replaced AS MATERIALIZED (
		       SELECT DISTINCT ON (c.fingerprint) c.fingerprint, latest.ref AS address, latest.fingerprint AS successor
		         FROM ended JOIN latest ON latest.run_id = ended.id
		         JOIN discovery_findings before ON before.tenant_id = $1 AND before.source_id = ended.source_id
		              AND before.kind = 'x509_certificate' AND before.ref = latest.ref AND before.run_id <> ended.id
		         JOIN certificates c ON c.tenant_id = $1 AND c.fingerprint = lower(before.fingerprint)
		        WHERE `+foundByScanOnlySQL+`
		        ORDER BY c.fingerprint, latest.ref),
		     read AS MATERIALIZED (
		       SELECT df.id, df.kind, df.ref FROM discovery_findings df
		        WHERE df.tenant_id = $1 AND df.kind = 'x509_certificate'
		          AND df.fingerprint IN (SELECT fingerprint FROM replaced UNION ALL SELECT upper(fingerprint) FROM replaced)),
		     `+currentSightingsSQL+`,
		     elsewhere AS (SELECT lower(fingerprint) AS fingerprint FROM shown)
		SELECT fingerprint, address, successor FROM replaced
		 WHERE fingerprint NOT IN (SELECT fingerprint FROM elsewhere) ORDER BY fingerprint`, tenantID, runID)
	if err != nil {
		return nil, fmt.Errorf("store: certificates replaced at an address: %w", err)
	}
	defer rows.Close()
	var out []CertificateReplacedByScan
	for rows.Next() {
		var change CertificateReplacedByScan
		if err := rows.Scan(&change.Fingerprint, &change.Address, &change.By); err != nil {
			return nil, err
		}
		if !slices.Contains(decided.NotFound, change.Fingerprint) && !slices.Contains(decided.Replaced, change.Fingerprint) {
			out = append(out, change)
		}
	}
	return out, rows.Err()
}

// replacedAtItsPlaceSQL holds for a certificate c that a scan found in a file where trstctl has since
// installed a certificate that it issued, for the endpoint of a live identity that has not put c
// back. Hosts of one kind share their paths, so the agent that read the file must be the one that
// the destination names.
const replacedAtItsPlaceSQL = `EXISTS (
	SELECT 1 FROM discovery_findings old
	  JOIN discovery_runs seen_by ON seen_by.tenant_id = old.tenant_id AND seen_by.id = old.run_id
	  JOIN deployment_targets t ON t.tenant_id = old.tenant_id AND btrim(t.config->>'cert_path') = btrim(old.ref)
	       AND t.config->>'required_agent_id' = seen_by.executed_by_agent_id::text
	  JOIN identities i ON i.tenant_id = t.tenant_id AND t.id::text = i.attributes->>'deployment_target_id' AND i.status NOT IN ('revoked', 'retired', 'handed_over')
	  JOIN connector_delivery_receipts d ON d.tenant_id = i.tenant_id AND d.identity_id = i.id
	  JOIN certificates n ON n.tenant_id = d.tenant_id AND n.fingerprint = d.fingerprint
	 WHERE old.tenant_id = c.tenant_id AND old.kind = 'x509_certificate' AND lower(old.fingerprint) = c.fingerprint
	   AND d.destination = 'connector.deploy' AND d.status IN ('delivered', 'verified')
	   AND n.issuance_idempotency_key <> '' AND n.fingerprint <> c.fingerprint AND n.status <> 'revoked'
	   AND c.fingerprint IS DISTINCT FROM ` + lastServedFingerprintSQL + `)`

// foundByScanOnlySQL holds for an active certificate c that nothing but a scan told us about.
const foundByScanOnlySQL = `c.status = 'active' AND c.issuance_idempotency_key = '' AND (c.source LIKE 'discovery:%' OR c.source LIKE 'host-adopted:%')`

// replacedByScanSQL holds for a certificate c that is superseded because a scan read another one
// at its address, and for no other reason. A forgotten server behind the same address can show it again.
const replacedByScanSQL = `c.status = 'superseded' AND c.replaced_by_fingerprint <> ''`

// ApplyCertificatePresenceTx records what a finished scan showed. A certificate that was revoked,
// replaced or issued by trstctl in the meantime keeps its state.
func (s *Store) ApplyCertificatePresenceTx(ctx context.Context, tx pgx.Tx, tenantID string, notFound, replaced, inUse []string, replacedByScan []CertificateReplacedByScan, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = '`+CertificateNotFound+`'
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[]) AND `+foundByScanOnlySQL, tenantID, notFound); err != nil {
		return fmt.Errorf("store: certificates no longer found: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = 'superseded'
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[]) AND `+foundByScanOnlySQL, tenantID, replaced); err != nil {
		return fmt.Errorf("store: certificates replaced at their place: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE certificates c SET status = 'active', replaced_at_address = '', replaced_at = NULL, replaced_by_fingerprint = ''
		 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[])
		   AND (c.status IN ('`+CertificateNotFound+`', '`+CertificateTrustAnchor+`') OR `+replacedByScanSQL+`)`, tenantID, inUse); err != nil {
		return fmt.Errorf("store: certificates in use again: %w", err)
	}
	return s.applyReplacedByScanTx(ctx, tx, tenantID, replacedByScan, at)
}

// applyReplacedByScanTx retires the certificates that a scan no longer finds at their address, and
// proposes their owner for the certificate that took the place. A proposal needs a certificate
// without an owner and never replaces one.
func (s *Store) applyReplacedByScanTx(ctx context.Context, tx pgx.Tx, tenantID string, changes []CertificateReplacedByScan, at time.Time) error {
	if len(changes) == 0 {
		return nil
	}
	fingerprints, addresses, successors := make([]string, len(changes)), make([]string, len(changes)), make([]string, len(changes))
	for i, change := range changes {
		fingerprints[i], addresses[i], successors[i] = change.Fingerprint, change.Address, change.By
	}
	if _, err := tx.Exec(ctx, `
		UPDATE certificates c SET status = 'superseded', replaced_at_address = m.address, replaced_at = $5, replaced_by_fingerprint = m.successor
		  FROM unnest($2::text[], $3::text[], $4::text[]) AS m(fingerprint, address, successor)
		 WHERE c.tenant_id = $1 AND c.fingerprint = m.fingerprint AND `+foundByScanOnlySQL,
		tenantID, fingerprints, addresses, successors, at); err != nil {
		return fmt.Errorf("store: certificates replaced at an address: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE certificates n SET proposed_owner_id = old.owner_id
		  FROM unnest($2::text[], $3::text[]) AS m(fingerprint, successor)
		  JOIN certificates old ON old.tenant_id = $1 AND old.fingerprint = m.fingerprint
		 WHERE n.tenant_id = $1 AND n.fingerprint = m.successor AND n.owner_id IS NULL AND old.owner_id IS NOT NULL
		   AND old.replaced_by_fingerprint = m.successor AND n.proposed_owner_id IS DISTINCT FROM old.owner_id`,
		tenantID, fingerprints, successors); err != nil {
		return fmt.Errorf("store: owner proposed for a certificate that replaced another: %w", err)
	}
	return nil
}

// CertificateLastSeen says where and when a scan last listed a certificate.
type CertificateLastSeen struct {
	Place string
	At    time.Time
}

// lastSeenRead reads, for each fingerprint that a scan listed, the place and time of its newest
// sighting.
func lastSeenRead(tenantID string, fingerprints []string, out map[string]CertificateLastSeen) readStep {
	bothCases := make([]string, 0, 2*len(fingerprints))
	for _, fingerprint := range fingerprints {
		bothCases = append(bothCases, strings.ToLower(fingerprint), strings.ToUpper(fingerprint))
	}
	return readStep{TenantRead{sql: `
			SELECT DISTINCT ON (lower(fingerprint)) lower(fingerprint), ref, last_seen_at
			  FROM discovery_findings
			 WHERE tenant_id = $1 AND kind = 'x509_certificate' AND fingerprint = ANY($2::text[])
			 ORDER BY lower(fingerprint), last_seen_at DESC, ref`, args: []any{tenantID, bothCases}},
		func(rows pgx.Rows) error {
			for rows.Next() {
				var fingerprint string
				var seen CertificateLastSeen
				if err := rows.Scan(&fingerprint, &seen.Place, &seen.At); err != nil {
					return err
				}
				out[fingerprint] = seen
			}
			return rows.Err()
		}}
}
