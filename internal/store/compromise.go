// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/migration"
)

// The reads behind the compromise of an own CA. Such a CA may have signed for a whole
// estate, so each question is one statement over a set and never one per certificate,
// service or host.

// SignedCertificate is what a compromise response reads of one certificate.
type SignedCertificate struct {
	ID, Fingerprint, Serial, Location string
	SANs                              []string
	DER                               []byte
}

// SignedLiveCertificatesPage pages, by certificate ID after after, the unexpired and
// unrevoked certificates in the issuance ledgers of the named authorities.
func (s *Store) SignedLiveCertificatesPage(ctx context.Context, tenantID string, caIDs []string, after string, limit int) ([]SignedCertificate, error) {
	if after == "" {
		after = ZeroUUID
	}
	var out []SignedCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, serial, deployment_location, sans, certificate_der
		  FROM certificates
		 WHERE tenant_id = $1 AND id > $3::uuid AND status = 'active' AND revoked_at IS NULL AND octet_length(certificate_der) > 0
		   AND (not_after IS NULL OR not_after > now())
		   AND serial IN (SELECT serial FROM ca_issued_certs
		                   WHERE tenant_id = $1 AND ca_id = ANY($2::uuid[]) AND revoked_at IS NULL)
		 ORDER BY certificates.id LIMIT $4`, tenantID, caIDs, after, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (SignedCertificate, error) {
			var c SignedCertificate
			err := row.Scan(&c.ID, &c.Fingerprint, &c.Serial, &c.Location, &c.SANs, &c.DER)
			return c, err
		})
		return err
	})
	return out, err
}

// ServedSite is an identity with a destination and the certificate it serves now.
type ServedSite struct {
	IdentityID, Name, OwnerID, OwnerName, Status string
	TargetName, TargetType, AgentName            string
	TargetFound, TargetEnabled                   bool
	TargetConfig                                 []byte
	Fingerprint                                  string
}

// SitesServing names the identities whose destination serves one of the certificates: the
// one that its last completed delivery or rollback named, else, without such a receipt, its
// one active internally issued certificate. An identity that a replacement binding took
// over, or that ended, serves nothing.
func (s *Store) SitesServing(ctx context.Context, tenantID string, fingerprints []string) ([]ServedSite, error) {
	var out []ServedSite
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH candidates AS MATERIALIZED (
		    SELECT i.id, i.name, i.owner_id, i.status, i.attributes->>'deployment_target_id' AS target_id
		      FROM identities i
		     WHERE i.tenant_id = $1 AND i.kind = 'x509_certificate'
		       AND i.status NOT IN ('revoked', 'retired', 'handed_over')
		       AND coalesce(i.attributes->>'deployment_target_id', '') <> ''
		       AND i.id::text NOT IN (SELECT r.attributes->>'endpoint_replaces_identity_id' FROM identities r
		             WHERE r.tenant_id = $1 AND r.status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
		               AND r.attributes->>'endpoint_replaces_identity_id' IS NOT NULL)
		), received AS MATERIALIZED (
		    SELECT DISTINCT ON (d.identity_id) d.identity_id, d.fingerprint
		      FROM connector_delivery_receipts d
		     WHERE d.tenant_id = $1 AND d.identity_id IN (SELECT id FROM candidates) AND d.fingerprint <> ''
		       AND ((d.destination IN ('connector.deploy', 'endpoint.renew') AND d.status IN ('delivered', 'verified'))
		         OR (d.destination = 'connector.rollback' AND d.status = 'rolled_back'))
		     ORDER BY d.identity_id, d.updated_at DESC, d.id DESC
		), issued_names AS (
		    SELECT c.owner_id, n.name, c.fingerprint
		      FROM certificates c CROSS JOIN LATERAL unnest(c.sans) AS n(name)
		     WHERE c.tenant_id = $1 AND c.status = 'active' AND (c.source = 'issued' OR c.issuance_idempotency_key <> '')
		), named AS (
		    SELECT k.id AS identity_id, min(n.fingerprint) AS fingerprint
		      FROM candidates k
		      JOIN issued_names n ON n.owner_id = k.owner_id AND n.name = k.name
		      LEFT JOIN received r ON r.identity_id = k.id
		     WHERE r.identity_id IS NULL
		     GROUP BY k.id HAVING count(DISTINCT n.fingerprint) = 1
		), served AS (
		    SELECT identity_id, fingerprint FROM received UNION ALL SELECT identity_id, fingerprint FROM named
		)
		SELECT k.id::text, k.name, coalesce(k.owner_id::text, ''), coalesce(o.name, ''), k.status,
		       coalesce(t.name, ''), coalesce(t.type, ''), coalesce(a.name, ''), t.id IS NOT NULL, coalesce(t.enabled, false),
		       coalesce(t.config::text, ''), v.fingerprint
		  FROM served v
		  JOIN candidates k ON k.id = v.identity_id
		  LEFT JOIN owners o ON o.tenant_id = $1 AND o.id = k.owner_id
		  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = k.target_id
		  LEFT JOIN agents a ON a.tenant_id = $1 AND a.id::text = t.config->>'required_agent_id'
		 WHERE v.fingerprint IN (SELECT unnest($2::text[]))`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ServedSite, error) {
			var v ServedSite
			var config string
			err := row.Scan(&v.IdentityID, &v.Name, &v.OwnerID, &v.OwnerName, &v.Status, &v.TargetName,
				&v.TargetType, &v.AgentName, &v.TargetFound, &v.TargetEnabled, &config, &v.Fingerprint)
			v.TargetConfig = []byte(config)
			return v, err
		})
		return err
	})
	return out, err
}

// TrustStoreFile is one certificate that the latest inventory of a host's trust stores shows.
type TrustStoreFile struct {
	AgentID, HostName, Ref, Fingerprint string
}

// TrustStoresHolding lists where the latest inventory of each host's trust stores shows one of
// the certificates in the operating system's store, as HostTrustStoreHolds does for one host
// and one certificate.
func (s *Store) TrustStoresHolding(ctx context.Context, tenantID string, fingerprints []string) ([]TrustStoreFile, error) {
	var out []TrustStoreFile
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH latest AS MATERIALIZED (
		    SELECT DISTINCT ON (metadata->>'agent_id') metadata->>'agent_id' AS agent_id, run_id
		      FROM discovery_findings
		     WHERE tenant_id = $1 AND kind = 'trust-store'
		     ORDER BY metadata->>'agent_id', discovered_at DESC
		)
		SELECT l.agent_id, a.name, f.ref, lower(f.fingerprint)
		  FROM discovery_findings f
		  JOIN latest l ON l.agent_id = f.metadata->>'agent_id' AND l.run_id = f.run_id
		  JOIN agents a ON a.tenant_id = $1 AND a.id::text = l.agent_id
		 WHERE f.tenant_id = $1 AND f.kind = 'trust-store' AND lower(f.fingerprint) = ANY($2::text[])
		   AND f.metadata->>'trust_store_kind' IN ('os', 'windows') AND a.status <> 'offboarded'
		 ORDER BY a.name, f.ref`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[TrustStoreFile])
		return err
	})
	return out, err
}

// MigrationRunsNamingAnchor reads every migration run that installs or removes one of the
// certificates as a trust anchor, oldest first.
func (s *Store) MigrationRunsNamingAnchor(ctx context.Context, tenantID string, fingerprints []string) ([]migration.Run, error) {
	var out []migration.Run
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT r.aggregate FROM migration_runs r
		 WHERE r.tenant_id = $1 AND EXISTS (
		       SELECT 1 FROM unnest($2::text[]) AS wanted(fingerprint)
		        WHERE r.aggregate @> jsonb_build_object('waves', jsonb_build_array(jsonb_build_object('members',
		                  jsonb_build_array(jsonb_build_object('binding', jsonb_build_object('trust_anchor_fingerprint', wanted.fingerprint))))))
		           OR r.aggregate @> jsonb_build_object('anchor_removals', jsonb_build_array(jsonb_build_object('fingerprint', wanted.fingerprint))))
		 ORDER BY r.created_at, r.id`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		raw, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, body := range raw {
			var run migration.Run
			if err := json.Unmarshal(body, &run); err != nil {
				return err
			}
			out = append(out, run)
		}
		return nil
	})
	return out, err
}

// TargetsNamingFile names the destinations of one agent whose configuration names the file,
// for example as the CA that a service checks its clients against.
func (s *Store) TargetsNamingFile(ctx context.Context, tenantID, agentID, path string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t.name FROM deployment_targets t
		 WHERE t.tenant_id = $1 AND t.config->>'required_agent_id' = $2
		   AND EXISTS (SELECT 1 FROM jsonb_each_text(t.config) AS setting WHERE setting.value = $3)
		 ORDER BY t.name`, tenantID, agentID, path)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// DestinationSite names one destination and the identities bound to it.
type DestinationSite struct {
	ID, Destination, Site string
}

// DestinationSites names the destinations among ids. An address such as 127.0.0.1:443 is the
// same on every host; the identity and the destination say which site is meant.
func (s *Store) DestinationSites(ctx context.Context, tenantID string, ids []string) (map[string]DestinationSite, error) {
	out := map[string]DestinationSite{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t.id::text, t.name, coalesce(string_agg(DISTINCT i.name, ', '), '')
			  FROM deployment_targets t
			  LEFT JOIN identities i ON i.tenant_id = $1 AND i.kind = 'x509_certificate'
			        AND i.attributes->>'deployment_target_id' = t.id::text
			 WHERE t.tenant_id = $1 AND t.id::text = ANY($2::text[])
			 GROUP BY t.id, t.name`, tenantID, ids)
		if err != nil {
			return err
		}
		sites, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DestinationSite])
		for _, site := range sites {
			out[site.ID] = site
		}
		return err
	})
	return out, err
}
