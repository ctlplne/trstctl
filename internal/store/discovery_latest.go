// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// LatestDiscoveryFingerprintAt returns the fingerprint of the most recently seen
// finding of kind at ref from one source, so a rescan that observes the same thing
// can record nothing (P7's network probe: a rescan with no changes writes no new
// events).
func (s *Store) LatestDiscoveryFingerprintAt(ctx context.Context, tenantID, sourceID, kind, ref string) (string, bool, error) {
	var fingerprint string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT fingerprint FROM discovery_findings
			  WHERE tenant_id = $1 AND source_id = $2::uuid AND kind = $3 AND ref = $4
			  ORDER BY last_seen_at DESC, id DESC
			  LIMIT 1`, tenantID, sourceID, kind, ref).Scan(&fingerprint)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return fingerprint, true, nil
}

// OpenDiscoveryFindingsReplacedAt returns the findings of kind at ref from one source that nobody
// has answered or is investigating and whose fingerprint is not the one the place serves now, newest first and at
// most limit of them.
func (s *Store) OpenDiscoveryFindingsReplacedAt(ctx context.Context, tenantID, sourceID, kind, ref, currentFingerprint string, limit int) ([]DiscoveryFinding, error) {
	var out []DiscoveryFinding
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT f.id::text, f.tenant_id::text, f.run_id::text, f.source_id::text, f.kind, f.ref,
			        f.provenance, f.fingerprint, f.risk_score, f.metadata, f.discovered_at,
			        f.triage_status, f.managed_identity_id::text, f.triage_actor, f.triage_reason, f.triaged_at,
			        f.first_seen_at, f.last_seen_at, f.seen_count,
			        f.triage_assignee, f.triage_due_at, f.triage_evidence_ref, f.risk_accepted_until, f.attack_path_refused_origin
			   FROM discovery_findings f
			  WHERE f.tenant_id = $1 AND f.source_id = $2::uuid AND f.kind = $3 AND f.ref = $4
			    AND f.fingerprint <> $5 AND f.triage_status IN ('', 'unmanaged')
			  ORDER BY f.last_seen_at DESC, f.id DESC LIMIT $6`,
			tenantID, sourceID, kind, ref, currentFingerprint, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f DiscoveryFinding
			if err := scanDiscoveryFinding(rows, &f); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// ClaimedFindingsOfCertificateElsewhere returns the findings of the certificate with this
// fingerprint at other places than ref that a scan closed as managed with one of the reasons.
func (s *Store) ClaimedFindingsOfCertificateElsewhere(ctx context.Context, tenantID, fingerprint, ref string, reasons []string, limit int) ([]DiscoveryFinding, error) {
	var out []DiscoveryFinding
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT f.id::text, f.tenant_id::text, f.run_id::text, f.source_id::text, f.kind, f.ref,
			        f.provenance, f.fingerprint, f.risk_score, f.metadata, f.discovered_at,
			        f.triage_status, f.managed_identity_id::text, f.triage_actor, f.triage_reason, f.triaged_at,
			        f.first_seen_at, f.last_seen_at, f.seen_count,
			        f.triage_assignee, f.triage_due_at, f.triage_evidence_ref, f.risk_accepted_until, f.attack_path_refused_origin
			   FROM discovery_findings f
			  WHERE f.tenant_id = $1 AND f.fingerprint = $2 AND `+sightingElsewhereSQL("$3")+`
			    AND f.triage_status = 'managed' AND f.triage_actor LIKE 'agent:%' AND f.triage_reason = ANY($4::text[])
			  ORDER BY f.id LIMIT $5`,
			tenantID, strings.ToLower(strings.TrimSpace(fingerprint)), ref, reasons, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f DiscoveryFinding
			if err := scanDiscoveryFinding(rows, &f); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// CertificateAddressesElsewhere names the addresses other than ref where a network scan has seen
// the certificate with this fingerprint and nothing else since, at most limit of them.
func (s *Store) CertificateAddressesElsewhere(ctx context.Context, tenantID, fingerprint, ref string, limit int) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT ON (lower(btrim(f.ref))) f.ref FROM discovery_findings f
			  WHERE f.tenant_id = $1 AND f.fingerprint = $2 AND `+sightingElsewhereSQL("$3")+`
			  ORDER BY lower(btrim(f.ref)) LIMIT $4`,
			tenantID, strings.ToLower(strings.TrimSpace(fingerprint)), ref, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}
