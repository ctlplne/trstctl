// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// What is still to do about an incident is read from the current state; none of it is typed.

// IncidentRevokedSerial is a revoked certificate of a managed CA.
type IncidentRevokedSerial struct {
	CAID, Serial string
}

// RevokedSerialsOfFingerprints names the managed CA and serial of each of the certificates
// that such a CA issued and has revoked.
func (s *Store) RevokedSerialsOfFingerprints(ctx context.Context, tenantID string, fingerprints []string) ([]IncidentRevokedSerial, error) {
	var out []IncidentRevokedSerial
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT i.ca_id::text, i.serial FROM certificates c
			  JOIN ca_issued_certs i ON i.tenant_id = $1 AND ltrim(lower(i.serial), '0') = ltrim(lower(c.serial), '0')
			 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2) AND i.revoked_at IS NOT NULL
			 ORDER BY 1, 2`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (IncidentRevokedSerial, error) {
			var r IncidentRevokedSerial
			return r, row.Scan(&r.CAID, &r.Serial)
		})
		return err
	})
	return out, err
}

// CertificatesNotRevoked names the subjects of the certificates that the inventory does not
// yet hold as revoked, which is what waits for an external CA's answer.
func (s *Store) CertificatesNotRevoked(ctx context.Context, tenantID string, fingerprints []string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT subject FROM certificates
			 WHERE tenant_id = $1 AND fingerprint = ANY($2) AND status <> 'revoked' ORDER BY subject`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// HostCredential is a certificate that a host held when it was affected and has not replaced.
type HostCredential struct {
	Identity, Host string
}

// HostCredentialsToReplace lists what the affected hosts still hold from before the time
// given. A host is affected when a certificate of the incident was delivered to it, or when
// its agent's own certificate is covered.
func (s *Store) HostCredentialsToReplace(ctx context.Context, tenantID string, fingerprints, agentIDs []string, since time.Time) ([]HostCredential, error) {
	var out []HostCredential
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH affected AS (
			  SELECT DISTINCT t.config->>'required_agent_id' AS agent
			    FROM connector_delivery_receipts r
			    JOIN deployment_targets t ON t.tenant_id = $1 AND (t.id = r.bound_target_id OR t.name = r.target)
			   WHERE r.tenant_id = $1 AND r.fingerprint = ANY($2) AND r.status IN ('delivered', 'verified')
			  UNION SELECT unnest($3::text[])
			)
			SELECT i.name, a.name
			  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			  JOIN agents a ON a.tenant_id = i.tenant_id AND a.id::text = t.config->>'required_agent_id'
			  CROSS JOIN LATERAL (SELECT c.created_at FROM connector_delivery_receipts r
			        JOIN certificates c ON c.tenant_id = $1 AND c.fingerprint = r.fingerprint
			       WHERE r.tenant_id = $1 AND r.identity_id = i.id AND r.status IN ('delivered', 'verified')
			       ORDER BY r.updated_at DESC, r.id DESC LIMIT 1) held
			 WHERE i.tenant_id = $1 AND i.status IN `+servedByAgentStatuses+`
			   AND a.id::text IN (SELECT agent FROM affected WHERE agent IS NOT NULL)
			   AND held.created_at < $4
			 ORDER BY a.name, i.name`, tenantID, fingerprints, agentIDs, since.UTC())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (HostCredential, error) {
			var h HostCredential
			return h, row.Scan(&h.Identity, &h.Host)
		})
		return err
	})
	return out, err
}

// ReportSignedSince reports whether a signed report of the type was completed after a time.
func (s *Store) ReportSignedSince(ctx context.Context, tenantID, reportType string, since time.Time) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM compliance_report_runs
			 WHERE tenant_id = $1 AND report_type = $2 AND status = 'completed' AND completed_at >= $3)`,
			tenantID, reportType, since.UTC()).Scan(&found)
	})
	return found, err
}
