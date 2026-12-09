// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// IdentityKind is the discriminator for the Identity union.
type IdentityKind string

const (
	KindX509Certificate  IdentityKind = "x509_certificate"
	KindSSHCertificate   IdentityKind = "ssh_certificate"
	KindSSHKey           IdentityKind = "ssh_key"
	KindSecret           IdentityKind = "secret"
	KindAPIKey           IdentityKind = "api_key"
	KindWorkloadIdentity IdentityKind = "workload_identity"
)

// Identity is the abstract credential (X509Certificate | SSHCertificate | SSHKey
// | Secret | APIKey | WorkloadIdentity), discriminated by Kind. It stores
// metadata only — secret and key material live behind the crypto boundary
// (AN-3/AN-8), never in this row. It belongs to an Owner and, for issued
// credentials, was minted by an Issuer.
type Identity struct {
	ID         string
	TenantID   string
	Kind       IdentityKind
	Name       string
	OwnerID    string
	IssuerID   *string // nil for credentials with no issuer (e.g. a raw secret)
	Status     string
	NotBefore  *time.Time
	NotAfter   *time.Time
	Attributes json.RawMessage // kind-specific, non-secret metadata
	CreatedAt  time.Time
}

// jsonbOrEmpty renders raw JSON for a jsonb column, defaulting to an empty object
// so the NOT NULL DEFAULT '{}' columns always receive valid JSON.
func jsonbOrEmpty(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "{}"
	}
	return string(raw)
}

// UpsertIdentity inserts or updates an identity in its tenant context
// (RLS-enforced).
func (s *Store) UpsertIdentity(ctx context.Context, id Identity) error {
	return s.WithTenant(ctx, id.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO identities
			        (id, tenant_id, kind, name, owner_id, issuer_id, status, not_before, not_after, attributes)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
			 ON CONFLICT (tenant_id, id) DO UPDATE
			    SET kind = EXCLUDED.kind, name = EXCLUDED.name, owner_id = EXCLUDED.owner_id,
			        issuer_id = EXCLUDED.issuer_id, status = EXCLUDED.status,
			        not_before = EXCLUDED.not_before, not_after = EXCLUDED.not_after,
			        attributes = EXCLUDED.attributes`,
			id.ID, id.TenantID, string(id.Kind), id.Name, id.OwnerID, id.IssuerID,
			id.Status, id.NotBefore, id.NotAfter, jsonbOrEmpty(id.Attributes))
		return err
	})
}

// CreateIdentity inserts a new identity with a server-generated id, in the
// initial lifecycle status (the column default 'requested'); lifecycle changes
// thereafter go through the orchestrator. It returns the identity populated with
// id, status, and created_at.
func (s *Store) CreateIdentity(ctx context.Context, it Identity) (Identity, error) {
	err := s.WithTenant(ctx, it.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO identities (id, tenant_id, kind, name, owner_id, issuer_id, not_before, not_after, attributes)
			 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8::jsonb)
			 RETURNING id::text, status, created_at`,
			it.TenantID, string(it.Kind), it.Name, it.OwnerID, it.IssuerID,
			it.NotBefore, it.NotAfter, jsonbOrEmpty(it.Attributes)).
			Scan(&it.ID, &it.Status, &it.CreatedAt)
	})
	return it, err
}

// ListIdentitiesPage returns up to limit identities with id greater than afterID
// (keyset pagination; pass ZeroUUID for the first page).
func (s *Store) ListIdentitiesPage(ctx context.Context, tenantID, afterID string, limit int) ([]Identity, error) {
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
			        status, not_before, not_after, attributes, created_at
			   FROM identities WHERE tenant_id = $1 AND id > $2 ORDER BY identities.id LIMIT $3`,
			tenantID, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				it    Identity
				kind  string
				attrs []byte
			)
			if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
				return err
			}
			it.Kind = IdentityKind(kind)
			it.Attributes = attrs
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// SearchIdentitiesPage applies the operator's literal search within one RLS
// tenant before keyset pagination. The empty case retains the indexed list
// query; filtering never loads an unbounded estate into the control plane.
func (s *Store) SearchIdentitiesPage(ctx context.Context, tenantID, afterID string, limit int, query string, filterKind IdentityKind) ([]Identity, error) {
	query = strings.TrimSpace(query)
	if query == "" && filterKind == "" {
		return s.ListIdentitiesPage(ctx, tenantID, afterID, limit)
	}
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT i.id::text, i.tenant_id::text, i.kind, i.name, i.owner_id::text, i.issuer_id::text,
			        i.status, i.not_before, i.not_after, i.attributes, i.created_at
			   FROM identities i
			   LEFT JOIN owners o ON o.tenant_id = $1 AND o.tenant_id = i.tenant_id AND o.id = i.owner_id
			  WHERE i.tenant_id = $1 AND i.id > $2
			    AND ($4::text = '' OR i.kind = $4)
			    AND ($5::text = '' OR
			         strpos(lower(i.name), lower($5)) > 0 OR
			         i.id::text = lower($5) OR
			         strpos(lower(i.kind), lower($5)) > 0 OR
			         strpos(lower(i.status), lower($5)) > 0 OR
			         strpos(lower(coalesce(o.name, '')), lower($5)) > 0 OR
			         strpos(lower(coalesce(o.environment, '')), lower($5)) > 0)
			  ORDER BY i.id LIMIT $3`, tenantID, afterID, limit, string(filterKind), query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				it    Identity
				kind  string
				attrs []byte
			)
			if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
				return err
			}
			it.Kind = IdentityKind(kind)
			it.Attributes = attrs
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// IdentityStatusCounts aggregates the complete tenant read model for the
// operator's lifecycle tiles. A cursor page is never an estate-wide count.
func (s *Store) IdentityStatusCounts(ctx context.Context, tenantID string) (map[string]int64, error) {
	counts := make(map[string]int64)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT status, count(*) FROM identities WHERE tenant_id = $1 GROUP BY status`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var status string
			var count int64
			if err := rows.Scan(&status, &count); err != nil {
				return err
			}
			counts[status] = count
		}
		return rows.Err()
	})
	return counts, err
}

// SetIdentityStatusTx updates an identity's lifecycle status on the caller's
// transaction, so a state change and its outbox side effect (AN-6) commit
// atomically. It is tenant-scoped; the caller supplies a WithTenant transaction.
func (s *Store) SetIdentityStatusTx(ctx context.Context, tx pgx.Tx, tenantID, id, status string) error {
	_, err := tx.Exec(ctx,
		`UPDATE identities SET status = $3 WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, status)
	return err
}

// BindIdentityDeploymentTargetTx projects identity.connector_target_bound by
// merging non-secret connector routing metadata into the identity attributes.
func (s *Store) BindIdentityDeploymentTargetTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, targetID, connectorName, targetName, deploymentRoute string) error {
	_, err := tx.Exec(ctx,
		`UPDATE identities
		    SET attributes = COALESCE(attributes, '{}'::jsonb) ||
		        jsonb_build_object(
		          'connector', $3::text,
		          'deployment_connector', $3::text,
		          'target', $4::text,
		          'deployment_target', $4::text,
		          'deployment_target_id', $5::text
		        ) ||
		        jsonb_strip_nulls(jsonb_build_object(
		          'deployment_route', NULLIF($6::text, '')
		        ))
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, identityID, connectorName, targetName, targetID, deploymentRoute)
	return err
}

// GetIdentity loads an identity in its tenant context.
func (s *Store) GetIdentity(ctx context.Context, tenantID, id string) (Identity, error) {
	var (
		it    Identity
		kind  string
		attrs []byte
	)
	err := s.tenantQueryRow(ctx, tenantID,
		`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
		        status, not_before, not_after, attributes, created_at
		   FROM identities WHERE tenant_id = $1 AND id = $2`, []any{tenantID, id},
		func(row pgx.Row) error {
			return row.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt)
		})
	it.Kind = IdentityKind(kind)
	it.Attributes = attrs
	return it, err
}

// ListIdentitiesByIDs reads one bounded assessment selection in a single
// tenant transaction. Missing IDs remain absent from the result.
func (s *Store) ListIdentitiesByIDs(ctx context.Context, tenantID string, ids []string) ([]Identity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var out []Identity
	err := s.tenantQuery(ctx, tenantID,
		`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
		        status, not_before, not_after, attributes, created_at
		   FROM identities
		  WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, []any{tenantID, ids},
		func(rows pgx.Rows) error {
			for rows.Next() {
				var (
					it    Identity
					kind  string
					attrs []byte
				)
				if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
					&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
					return err
				}
				it.Kind = IdentityKind(kind)
				it.Attributes = attrs
				out = append(out, it)
			}
			return rows.Err()
		})
	return out, err
}

// FindIdentityByName returns the newest identity with this tenant-local name that
// is not revoked or retired, so a second enrollment for the same DNS name binds the
// identity discovery already claimed instead of minting a twin (DP2-019).
func (s *Store) FindIdentityByName(ctx context.Context, tenantID, name string) (Identity, bool, error) {
	var (
		it    Identity
		kind  string
		attrs []byte
	)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
			        status, not_before, not_after, attributes, created_at
			   FROM identities
			  WHERE tenant_id = $1 AND name = $2 AND status NOT IN ('revoked', 'retired')
			  ORDER BY created_at DESC
			  LIMIT 1`, tenantID, name).
			Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, err
	}
	it.Kind = IdentityKind(kind)
	it.Attributes = attrs
	return it, true, nil
}

// ListIdentities returns all identities for a tenant.
func (s *Store) ListIdentities(ctx context.Context, tenantID string) ([]Identity, error) {
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = listIdentitiesTx(ctx, tx, tenantID)
		return err
	})
	return out, err
}

func listIdentitiesTx(ctx context.Context, tx pgx.Tx, tenantID string) ([]Identity, error) {
	var out []Identity
	rows, err := tx.Query(ctx,
		`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
		        status, not_before, not_after, attributes, created_at
		   FROM identities WHERE tenant_id = $1 ORDER BY created_at, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			it    Identity
			kind  string
			attrs []byte
		)
		if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
			&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
			return out, err
		}
		it.Kind = IdentityKind(kind)
		it.Attributes = attrs
		out = append(out, it)
	}
	return out, rows.Err()
}

// ListRevocableIdentitiesByIssuer returns active identity candidates with a
// historical issuer edge. A compromise run must also verify that each current
// active certificate was signed by that issuer's exact CA certificate before
// including the identity in the live blast radius. The issuer predicate is
// tenant-scoped under RLS (AN-1); a fleet incident never trusts a caller-supplied
// identity list as the denominator.
func (s *Store) ListRevocableIdentitiesByIssuer(ctx context.Context, tenantID, issuerID string) ([]Identity, error) {
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text,
			        status, not_before, not_after, attributes, created_at
			   FROM identities
			  WHERE tenant_id = $1
			    AND issuer_id::text = $2
			    AND status = ANY($3)
			  ORDER BY created_at, id`,
			// renewal_failed is ACTIVE: the renewal did not produce a new certificate, so
			// the previous one is still deployed and still counts against the issuer.
			tenantID, issuerID, []string{"issued", "deployed", "renewing", "renewal_failed"})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				it    Identity
				kind  string
				attrs []byte
			)
			if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
				return err
			}
			it.Kind = IdentityKind(kind)
			it.Attributes = attrs
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}
