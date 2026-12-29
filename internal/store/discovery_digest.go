// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// DigestFinding is a finding that the message at the end of a scan may name,
// with the person who answers for it.
type DigestFinding struct {
	DiscoveryFinding
	OwnerID    string
	OwnerName  string
	OwnerEmail string
	// Reported is the band an earlier message named this finding in, or nothing.
	Reported string
}

// maxDigestFindings bounds the findings of one scan that a message weighs.
const maxDigestFindings = 20000

// OpenFindingsOfRunTx returns the open findings that the run saw, each with the band that an
// earlier message reported it in, so the caller can leave out what was reported before.
func (s *Store) OpenFindingsOfRunTx(ctx context.Context, tx pgx.Tx, tenantID, runID string) ([]DigestFinding, error) {
	rows, err := tx.Query(ctx, digestFindingSQL+`
		 WHERE f.tenant_id = $1 AND f.run_id = $2::uuid
		   AND f.triage_status IN ('', 'unmanaged', 'investigating')
		 ORDER BY f.risk_score DESC, f.ref, f.id LIMIT $3`, tenantID, runID, maxDigestFindings)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DigestFinding
	for rows.Next() {
		f, err := scanDigestFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// NewUnissuedCertificatesOfRunTx returns the certificates that a scan saw for the first time
// although its source had a scan before, and that trstctl neither issued nor already held.
func (s *Store) NewUnissuedCertificatesOfRunTx(ctx context.Context, tx pgx.Tx, tenantID, runID string) ([]DigestFinding, error) {
	rows, err := tx.Query(ctx, digestFindingSQL+`
		 JOIN discovery_runs r ON r.tenant_id = f.tenant_id AND r.id = f.run_id
		 WHERE f.tenant_id = $1 AND f.run_id = $2::uuid AND f.kind = 'x509_certificate' AND f.seen_count = 1
		   AND EXISTS (SELECT 1 FROM discovery_runs p
		                WHERE p.tenant_id = r.tenant_id AND p.source_id = r.source_id AND p.id <> r.id
		                  AND p.completed_at IS NOT NULL AND p.created_at < r.created_at
		                  AND p.status IN ('succeeded', 'partial'))
		   -- A reconciled emergency certificate was ordered, offline.
		   AND NOT EXISTS (SELECT 1 FROM breakglass_offline_receipts b
		                    WHERE b.tenant_id = $1 AND b.fingerprint = lower(f.fingerprint))
		   AND NOT EXISTS (SELECT 1 FROM certificates h
		                    WHERE h.tenant_id = f.tenant_id AND lower(h.fingerprint) = lower(f.fingerprint)
		                      AND (h.created_at < r.created_at
		                           OR h.source IN ('issued', 'lifecycle')
		                           OR h.source LIKE 'protocol:%' OR h.source LIKE 'broker:%' OR h.source LIKE 'attested:%'))
		 ORDER BY f.ref, f.id`, tenantID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []DigestFinding
	for rows.Next() {
		f, err := scanDigestFinding(rows)
		if err != nil {
			return nil, err
		}
		found = append(found, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// The tenant's own CAs are not strangers, whichever file or chain shows them.
	authorities, err := s.OwnAuthorityFingerprintsTx(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	var out []DigestFinding
	for _, f := range found {
		if !authorities[strings.ToLower(f.Fingerprint)] {
			out = append(out, f)
		}
	}
	return out, nil
}

// digestFindingSQL selects a finding with its owner: an assignment made on the finding itself,
// else one made on the certificate with the same fingerprint, else the certificate's own owner.
const digestFindingSQL = `
	SELECT f.id::text, f.tenant_id::text, f.run_id::text, f.source_id::text, f.kind, f.ref, f.provenance,
	       f.fingerprint, f.risk_score, f.metadata, f.discovered_at, f.triage_status, f.alert_reported,
	       coalesce(o.id::text, ''), coalesce(o.name, ''), coalesce(o.email, '')
	  FROM discovery_findings f
	  LEFT JOIN certificates c ON c.tenant_id = f.tenant_id AND f.kind = 'x509_certificate'
	                          AND lower(c.fingerprint) = lower(f.fingerprint)
	  LEFT JOIN LATERAL (
	        SELECT a.owner_id FROM ownership_assignments a
	         WHERE a.tenant_id = f.tenant_id
	           AND a.inventory_id IN ('finding/' || f.id::text, 'certificate/' || c.id::text)
	         ORDER BY (a.inventory_id = 'finding/' || f.id::text) DESC LIMIT 1) asg ON true
	  LEFT JOIN owners o ON o.tenant_id = f.tenant_id AND o.id = coalesce(asg.owner_id, c.owner_id)`

func scanDigestFinding(row pgx.Rows) (DigestFinding, error) {
	var f DigestFinding
	var meta []byte
	if err := row.Scan(&f.ID, &f.TenantID, &f.RunID, &f.SourceID, &f.Kind, &f.Ref, &f.Provenance,
		&f.Fingerprint, &f.RiskScore, &meta, &f.DiscoveredAt, &f.TriageStatus, &f.Reported,
		&f.OwnerID, &f.OwnerName, &f.OwnerEmail); err != nil {
		return DigestFinding{}, err
	}
	f.Metadata = json.RawMessage(meta)
	return f, nil
}

// MarkDiscoveryFindingsReportedTx records the band in which a message named each finding.
func (s *Store) MarkDiscoveryFindingsReportedTx(ctx context.Context, tx pgx.Tx, tenantID string, bandByID map[string]string) error {
	for id, band := range bandByID {
		if _, err := tx.Exec(ctx,
			`UPDATE discovery_findings SET alert_reported = $3 WHERE tenant_id = $1 AND id = $2::uuid`,
			tenantID, id, band); err != nil {
			return err
		}
	}
	return nil
}

// DiscoverySourceOfRunTx returns the kind, name and config of the source that a run belongs to.
func (s *Store) DiscoverySourceOfRunTx(ctx context.Context, tx pgx.Tx, tenantID, runID string) (kind, name string, config json.RawMessage, err error) {
	var raw []byte
	err = tx.QueryRow(ctx,
		`SELECT s.kind, s.name, s.config FROM discovery_runs r
		   JOIN discovery_sources s ON s.tenant_id = r.tenant_id AND s.id = r.source_id
		  WHERE r.tenant_id = $1 AND r.id = $2::uuid`, tenantID, runID).Scan(&kind, &name, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil, nil
	}
	return kind, name, json.RawMessage(raw), err
}

// EnqueueDiscoveryDigestTx queues one message for the end of a scan. The key names the run and
// the receiver, so a replayed event never queues a second one. Re-projecting an event that this
// deployment projected before queues nothing.
func (s *Store) EnqueueDiscoveryDigestTx(ctx context.Context, tx pgx.Tx, tenantID, destination string, payload []byte, key string) error {
	if effectsAlreadyQueued(ctx) {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"discovery-risk-alert\x1f"+tenantID+"\x1f"+key); err != nil {
		return fmt.Errorf("store: lock discovery digest: %w", err)
	}
	var existing string
	err := tx.QueryRow(ctx,
		`SELECT destination FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2 ORDER BY id LIMIT 1`,
		tenantID, key).Scan(&existing)
	switch {
	case err == nil:
		if existing != destination {
			return fmt.Errorf("%w: discovery digest key is already bound", ErrIdempotencyConflict)
		}
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO outbox (tenant_id, destination, effect_lane, payload, idempotency_key)
		 VALUES ($1, $2, $2, $3, $4)`, tenantID, destination, payload, key); err != nil {
		return fmt.Errorf("store: enqueue discovery digest: %w", err)
	}
	return nil
}
