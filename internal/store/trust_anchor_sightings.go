// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// TrustAnchorSighting is one trust store on one host where an agent read a CA's
// certificate or key.
type TrustAnchorSighting struct {
	Host      string
	StoreKind string
	Profile   string
	// Path is the file or store entry that holds the anchor.
	Path string
	// Present is false when a later scan of the same stores no longer listed it.
	Present    bool
	LastSeenAt time.Time
}

// maxTrustAnchorSightings bounds one answer.
const maxTrustAnchorSightings = 10000

// TrustAnchorSightings lists where agents read the CA with this certificate
// fingerprint or public key. Only reports that the control plane bound to an
// agent's own certificate count. An anchor is gone when the newest successful
// scan of its source did not list it and that scan read every store.
func (s *Store) TrustAnchorSightings(ctx context.Context, tenantID, fingerprint, spki string) ([]TrustAnchorSighting, error) {
	var out []TrustAnchorSighting
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH anchors AS MATERIALIZED (
			  SELECT f.source_id, f.run_id, f.ref, f.last_seen_at, f.metadata FROM discovery_findings f
			   WHERE f.tenant_id = $1 AND f.kind = 'trust-store' AND coalesce(f.metadata->>'agent_id', '') <> ''
			     AND (lower(f.fingerprint) = lower($2) OR ($3 <> '' AND lower(f.metadata->>'spki_sha256') = lower($3)))),
			newest AS (
			  SELECT DISTINCT ON (r.source_id) r.source_id, r.id FROM discovery_runs r
			   WHERE r.tenant_id = $1 AND r.status = 'succeeded' AND r.completed_at IS NOT NULL AND NOT r.dry_run
			     AND r.source_id IN (SELECT source_id FROM anchors)
			   ORDER BY r.source_id, r.created_at DESC, r.id DESC),
			partial AS (
			  SELECT DISTINCT f.source_id FROM discovery_findings f JOIN newest n ON n.id = f.run_id
			   WHERE f.tenant_id = $1 AND f.metadata->>'scan_incomplete' = 'true')
			SELECT coalesce(a.metadata->>'host', ''), coalesce(a.metadata->>'trust_store_kind', ''), coalesce(a.metadata->>'profile', ''),
			       a.ref, coalesce(a.run_id = n.id, true) OR a.source_id IN (SELECT source_id FROM partial), a.last_seen_at
			  FROM anchors a LEFT JOIN newest n ON n.source_id = a.source_id
			 ORDER BY 1, 4 LIMIT $4`, tenantID, fingerprint, spki, maxTrustAnchorSightings)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (TrustAnchorSighting, error) {
			var a TrustAnchorSighting
			err := row.Scan(&a.Host, &a.StoreKind, &a.Profile, &a.Path, &a.Present, &a.LastSeenAt)
			return a, err
		})
		return err
	})
	return out, err
}

// AuthorityCertificateFingerprints lists the recorded certificates that one CA
// authority issued.
func (s *Store) AuthorityCertificateFingerprints(ctx context.Context, tenantID, authorityID string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.fingerprint FROM certificates c
			  JOIN (SELECT DISTINCT ltrim(lower(serial), '0') AS serial FROM ca_issued_certs
			         WHERE tenant_id = $1 AND ca_id::text = $2) i ON i.serial = ltrim(lower(c.serial), '0')
			 WHERE c.tenant_id = $1`, tenantID, authorityID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}
