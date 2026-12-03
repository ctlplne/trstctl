// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// SPIFFEUpstreamJWTKey is a JWT signing key a SPIRE server published through
// the trstctl upstream authority plugin (A205). Every server of the tenant
// receives every such key, so they verify each other's JWT-SVIDs.
type SPIFFEUpstreamJWTKey struct {
	TenantID string
	KeyID    string
	// PublicKeyDER is the PKIX public key.
	PublicKeyDER []byte
	// ExpiresAt is nil only for a key published before N0025, which is not
	// served; every key published since expires.
	ExpiresAt *time.Time
	Tainted   bool
	// TrustDomain, CAID and ApprovalID come from the upstream standing
	// approval the publisher held, never from the request. A key published
	// before N0025 has none of them and is not served until it is published
	// again.
	TrustDomain string
	CAID        string
	ApprovalID  string
	PublishedBy string
	PublishedAt time.Time
	UpdatedAt   time.Time
	// RevokedAt is set once a key is revoked; a revoked key is never served.
	RevokedAt     *time.Time
	RevokedBy     string
	RevokeReason  string
	EventSequence uint64
}

// ErrSPIFFEUpstreamJWTKeyConflict refuses a key ID already published with a
// different public key, or a change other than tainting.
var ErrSPIFFEUpstreamJWTKeyConflict = errors.New("store: that JWT key ID is published with a different key")

// ApplySPIFFEUpstreamJWTKeyPublishedTx projects spiffe.upstream_jwt_key.published.
// A key keeps its public key, trust domain, publisher and expiry; a later
// event may only taint it, and a replay converges. The one exception is a key
// published before N0025 (empty trust domain): the first publication under an
// approval adopts it. A revoked key stays revoked.
func (s *Store) ApplySPIFFEUpstreamJWTKeyPublishedTx(ctx context.Context, tx pgx.Tx, k SPIFFEUpstreamJWTKey) error {
	tag, err := tx.Exec(ctx,
		`INSERT INTO spiffe_upstream_jwt_keys AS o (tenant_id, key_id, public_key_der, expires_at, tainted, published_by,
		                                       published_at, updated_at, event_sequence, trust_domain, ca_id, approval_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8, $9, $10, $11)
		 ON CONFLICT (tenant_id, key_id) DO UPDATE
		    SET tainted = o.tainted OR EXCLUDED.tainted,
		        trust_domain = CASE WHEN o.trust_domain = '' THEN EXCLUDED.trust_domain ELSE o.trust_domain END,
		        ca_id = CASE WHEN o.trust_domain = '' THEN EXCLUDED.ca_id ELSE o.ca_id END,
		        approval_id = CASE WHEN o.trust_domain = '' THEN EXCLUDED.approval_id ELSE o.approval_id END,
		        published_by = CASE WHEN o.trust_domain = '' THEN EXCLUDED.published_by ELSE o.published_by END,
		        expires_at = CASE WHEN o.trust_domain = '' THEN EXCLUDED.expires_at ELSE o.expires_at END,
		        updated_at = EXCLUDED.updated_at, event_sequence = EXCLUDED.event_sequence
		  WHERE o.event_sequence < EXCLUDED.event_sequence
		    AND o.public_key_der = EXCLUDED.public_key_der
		    AND (o.trust_domain = ''
		         OR (o.trust_domain = EXCLUDED.trust_domain AND o.published_by = EXCLUDED.published_by
		             AND o.expires_at IS NOT DISTINCT FROM EXCLUDED.expires_at))`,
		k.TenantID, k.KeyID, k.PublicKeyDER, k.ExpiresAt, k.Tainted, k.PublishedBy, k.PublishedAt,
		int64(k.EventSequence), k.TrustDomain, k.CAID, k.ApprovalID) // #nosec G115 -- event sequences fit int64 (CWE-190)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	// No row changed: either a replay of this or an earlier event, or a
	// different key under a published ID, which the command refuses first.
	var sequence int64
	var same bool
	err = tx.QueryRow(ctx,
		`SELECT event_sequence, public_key_der = $3 AND (trust_domain = '' OR (trust_domain = $5 AND published_by = $6
		                       AND expires_at IS NOT DISTINCT FROM $4))
		   FROM spiffe_upstream_jwt_keys WHERE tenant_id = $1 AND key_id = $2`,
		k.TenantID, k.KeyID, k.PublicKeyDER, k.ExpiresAt, k.TrustDomain, k.PublishedBy).Scan(&sequence, &same)
	if err != nil {
		return err
	}
	if !same && sequence < int64(k.EventSequence) { // #nosec G115 -- event sequences fit int64 (CWE-190)
		return ErrSPIFFEUpstreamJWTKeyConflict
	}
	return nil
}

// ApplySPIFFEUpstreamJWTKeyRevokedTx projects spiffe.upstream_jwt_key.revoked:
// the first revocation stands, and a replay converges.
func (s *Store) ApplySPIFFEUpstreamJWTKeyRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, keyID, revokedBy, reason string, at time.Time, sequence uint64) error {
	_, err := tx.Exec(ctx,
		`UPDATE spiffe_upstream_jwt_keys
		    SET revoked_at = $3, revoked_by = $4, revoke_reason = $5, updated_at = $3, event_sequence = $6
		  WHERE tenant_id = $1 AND key_id = $2 AND revoked_at IS NULL AND event_sequence < $6`,
		tenantID, keyID, at, revokedBy, reason,
		int64(sequence)) // #nosec G115 -- event sequences fit int64 (CWE-190)
	return err
}

const spiffeUpstreamJWTKeyColumns = `tenant_id::text, key_id, public_key_der, expires_at, tainted, published_by,
        published_at, updated_at, event_sequence, trust_domain, ca_id, approval_id, revoked_at, revoked_by, revoke_reason`

func scanSPIFFEUpstreamJWTKey(row pgx.Row, k *SPIFFEUpstreamJWTKey) error {
	var seq int64
	if err := row.Scan(&k.TenantID, &k.KeyID, &k.PublicKeyDER, &k.ExpiresAt, &k.Tainted, &k.PublishedBy,
		&k.PublishedAt, &k.UpdatedAt, &seq, &k.TrustDomain, &k.CAID, &k.ApprovalID, &k.RevokedAt, &k.RevokedBy,
		&k.RevokeReason); err != nil {
		return err
	}
	k.EventSequence = uint64(seq) // #nosec G115 -- non-negative by constraint (CWE-190)
	return nil
}

// GetSPIFFEUpstreamJWTKey returns one published key.
func (s *Store) GetSPIFFEUpstreamJWTKey(ctx context.Context, tenantID, keyID string) (SPIFFEUpstreamJWTKey, error) {
	var k SPIFFEUpstreamJWTKey
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanSPIFFEUpstreamJWTKey(tx.QueryRow(ctx,
			`SELECT `+spiffeUpstreamJWTKeyColumns+` FROM spiffe_upstream_jwt_keys WHERE tenant_id = $1 AND key_id = $2`,
			tenantID, keyID), &k)
	})
	return k, err
}

// ListSPIFFEUpstreamJWTKeys returns the tenant's served keys: attributed to a
// trust domain, unrevoked and unexpired at now, oldest first. all lists every
// trust domain (the operator view); otherwise only the named trust domains,
// and none named lists nothing.
func (s *Store) ListSPIFFEUpstreamJWTKeys(ctx context.Context, tenantID string, now time.Time, trustDomains []string, all bool) ([]SPIFFEUpstreamJWTKey, error) {
	var out []SPIFFEUpstreamJWTKey
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+spiffeUpstreamJWTKeyColumns+` FROM spiffe_upstream_jwt_keys
			  WHERE tenant_id = $1 AND trust_domain <> '' AND revoked_at IS NULL
			    AND expires_at IS NOT NULL AND expires_at > $2
			    AND ($4 OR trust_domain = ANY($3::text[]))
			  ORDER BY published_at, key_id`, tenantID, now, trustDomains, all)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k SPIFFEUpstreamJWTKey
			if err := scanSPIFFEUpstreamJWTKey(rows, &k); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// CountLiveSPIFFEUpstreamJWTKeys counts the served keys one publisher has in a
// trust domain, and all publishers have in it, at now.
func (s *Store) CountLiveSPIFFEUpstreamJWTKeys(ctx context.Context, tenantID, trustDomain, publisher string, now time.Time) (byPublisher, inTrustDomain int, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*) FILTER (WHERE published_by = $4), count(*)
			   FROM spiffe_upstream_jwt_keys
			  WHERE tenant_id = $1 AND trust_domain = $2 AND revoked_at IS NULL AND expires_at > $3`,
			tenantID, trustDomain, now, publisher).Scan(&byPublisher, &inTrustDomain)
	})
	return byPublisher, inTrustDomain, err
}

// ActiveCAUpstreamStandingApprovalFor is the caller's newest active approval at
// one authority, read outside a signing transaction.
func (s *Store) ActiveCAUpstreamStandingApprovalFor(ctx context.Context, tenantID, caID, principal string, now time.Time) (CAUpstreamStandingApproval, bool, error) {
	var a CAUpstreamStandingApproval
	var ok bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		a, ok, err = s.ActiveCAUpstreamStandingApprovalTx(ctx, tx, tenantID, caID, principal, now)
		return err
	})
	return a, ok, err
}

// UpstreamTrustDomainsForPrincipal lists the distinct trust domains of every
// upstream standing approval the principal was ever granted in the tenant,
// whatever its state: a SPIRE server's token whose approval lapsed stays
// scoped to its own trust domain and never becomes an operator view.
func (s *Store) UpstreamTrustDomainsForPrincipal(ctx context.Context, tenantID, principal string) ([]string, error) {
	var out []string
	if principal == "" {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT trust_domain FROM ca_upstream_standing_approvals
			  WHERE tenant_id = $1 AND principal = $2
			  ORDER BY trust_domain`, tenantID, principal)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}
