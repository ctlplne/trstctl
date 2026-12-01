// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrVaultCubbyholeNotFound reports a missing cubbyhole entry for this token.
var ErrVaultCubbyholeNotFound = errors.New("store: cubbyhole entry not found")

const (
	vaultCubbyholeTokenMaxRows   = 32
	vaultCubbyholeTokenMaxBytes  = 1 << 20
	vaultCubbyholeTenantMaxRows  = 1024
	vaultCubbyholeTenantMaxBytes = 64 << 20
	vaultCubbyholeMaxLifetime    = 24 * time.Hour
)

// VaultCubbyholeEntry is one sealed per-token scratch value served by the
// Vault/OpenBao shim. Sealed is ciphertext only.
type VaultCubbyholeEntry struct {
	TenantID  string
	TokenHash string
	Path      string
	Sealed    []byte
	ExpiresAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// PutVaultCubbyhole writes or replaces one entry of the token's cubbyhole.
func (s *Store) PutVaultCubbyhole(ctx context.Context, tenantID, tokenHash, path string, sealed []byte, expiresAt *time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "vault-cubbyhole-quota\x1f"+tenantID); err != nil {
			return err
		}
		var tenantRows, tenantBytes, tokenRows, tokenBytes, previousBytes int64
		var previousRows int64
		if err := tx.QueryRow(ctx,
			`SELECT count(*), COALESCE(sum(octet_length(sealed)), 0),
			        count(*) FILTER (WHERE token_sha256 = $2),
			        COALESCE(sum(octet_length(sealed)) FILTER (WHERE token_sha256 = $2), 0),
			        count(*) FILTER (WHERE token_sha256 = $2 AND path = $3),
			        COALESCE(sum(octet_length(sealed)) FILTER (WHERE token_sha256 = $2 AND path = $3), 0)
			   FROM vault_cubbyhole WHERE tenant_id = $1`, tenantID, tokenHash, path).
			Scan(&tenantRows, &tenantBytes, &tokenRows, &tokenBytes, &previousRows, &previousBytes); err != nil {
			return err
		}
		additionalRows := int64(1) - previousRows
		additionalBytes := int64(len(sealed)) - previousBytes
		if tenantRows+additionalRows > vaultCubbyholeTenantMaxRows ||
			tokenRows+additionalRows > vaultCubbyholeTokenMaxRows ||
			tenantBytes+additionalBytes > vaultCubbyholeTenantMaxBytes ||
			tokenBytes+additionalBytes > vaultCubbyholeTokenMaxBytes {
			return ErrVaultScratchQuota
		}
		maxExpiry := time.Now().UTC().Add(vaultCubbyholeMaxLifetime)
		if expiresAt != nil && expiresAt.Before(maxExpiry) {
			maxExpiry = expiresAt.UTC()
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO vault_cubbyhole (tenant_id, token_sha256, path, sealed, expires_at)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (tenant_id, token_sha256, path)
			 DO UPDATE SET sealed = EXCLUDED.sealed, expires_at = EXCLUDED.expires_at,
			               created_at = now(), updated_at = now()`,
			tenantID, tokenHash, path, sealed, maxExpiry)
		return err
	})
}

// ApplyVaultCubbyholeTokenRevokedTx removes token-owned scratch values when
// the token revocation event is projected. Replay is an exact no-op after the
// first deletion.
func (s *Store) ApplyVaultCubbyholeTokenRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, tokenID string) error {
	_, err := tx.Exec(ctx,
		`DELETE FROM vault_cubbyhole AS c USING api_tokens AS t
		  WHERE c.tenant_id = $1 AND t.tenant_id = $1 AND t.id = $2
		    AND c.token_sha256 = t.token_hash`, tenantID, tokenID)
	return err
}

// SweepExpiredVaultScratch reclaims a bounded number of sealed scratch rows
// across tenants. Each selected row carries its tenant identity; normal reads
// and writes continue through tenant RLS. The system worker runs before it has
// a request tenant and only removes expired data. Token retirement removes
// its rows in the same projection transaction as the revocation event.
func (s *Store) SweepExpiredVaultScratch(ctx context.Context, now time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 4096 {
		limit = 4096
	}
	//trstctl:system-query — cross-tenant system expiry maintenance deletes only selected tenant_id and token-key rows; no bearer or plaintext is returned (AN-1 exemption).
	shares, err := s.pool.Exec(ctx,
		`WITH due AS (SELECT tenant_id, token_sha256 FROM secret_shares
		  WHERE expires_at <= $1 ORDER BY expires_at, tenant_id, token_sha256
		  LIMIT $2 FOR UPDATE SKIP LOCKED)
		 DELETE FROM secret_shares AS s USING due
		 WHERE s.tenant_id = due.tenant_id AND s.token_sha256 = due.token_sha256`, now.UTC(), limit)
	if err != nil {
		return 0, err
	}
	//trstctl:system-query — cross-tenant system expiry maintenance traverses bounded tenant_id-identified scratch rows in expiry order and returns no sealed content (AN-1 exemption).
	expiredCubbyholes, err := s.pool.Exec(ctx,
		`WITH due AS (SELECT c.tenant_id, c.token_sha256, c.path
		  FROM vault_cubbyhole AS c
		  WHERE c.expires_at <= $1
		  ORDER BY c.expires_at, c.tenant_id, c.token_sha256, c.path
		  LIMIT $2 FOR UPDATE OF c SKIP LOCKED)
		 DELETE FROM vault_cubbyhole AS c USING due
		 WHERE c.tenant_id = due.tenant_id AND c.token_sha256 = due.token_sha256 AND c.path = due.path`, now.UTC(), limit)
	if err != nil {
		return int64(shares.RowsAffected()), err
	}
	//trstctl:system-query — cross-tenant system age maintenance deletes only expired tenant_id-identified scratch rows after their maximum lifetime (AN-1 exemption).
	agedCubbyholes, err := s.pool.Exec(ctx,
		`WITH due AS (SELECT c.tenant_id, c.token_sha256, c.path
		  FROM vault_cubbyhole AS c
		  WHERE c.created_at <= $1::timestamptz - interval '24 hours'
		  ORDER BY c.created_at, c.tenant_id, c.token_sha256, c.path
		  LIMIT $2 FOR UPDATE OF c SKIP LOCKED)
		 DELETE FROM vault_cubbyhole AS c USING due
		 WHERE c.tenant_id = due.tenant_id AND c.token_sha256 = due.token_sha256 AND c.path = due.path`, now.UTC(), limit)
	if err != nil {
		return int64(shares.RowsAffected() + expiredCubbyholes.RowsAffected()), err
	}
	return int64(shares.RowsAffected() + expiredCubbyholes.RowsAffected() + agedCubbyholes.RowsAffected()), nil
}

// GetVaultCubbyhole reads one live entry of the token's cubbyhole.
func (s *Store) GetVaultCubbyhole(ctx context.Context, tenantID, tokenHash, path string, now time.Time) (VaultCubbyholeEntry, error) {
	var out VaultCubbyholeEntry
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT tenant_id::text, token_sha256, path, sealed, expires_at, created_at, updated_at
			   FROM vault_cubbyhole
			  WHERE tenant_id = $1 AND token_sha256 = $2 AND path = $3
			    AND (expires_at IS NULL OR expires_at > $4)
			    AND created_at > $4 - interval '24 hours'`,
			tenantID, tokenHash, path, now.UTC()).
			Scan(&out.TenantID, &out.TokenHash, &out.Path, &out.Sealed, &out.ExpiresAt, &out.CreatedAt, &out.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return VaultCubbyholeEntry{}, ErrVaultCubbyholeNotFound
	}
	return out, err
}

// DeleteVaultCubbyhole removes one entry; a missing entry is not an error.
func (s *Store) DeleteVaultCubbyhole(ctx context.Context, tenantID, tokenHash, path string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`DELETE FROM vault_cubbyhole WHERE tenant_id = $1 AND token_sha256 = $2 AND path = $3`,
			tenantID, tokenHash, path)
		return err
	})
}

// ListVaultCubbyhole returns the live entry paths of the token's cubbyhole
// under prefix (a folder prefix ends with "/"; "" lists everything).
func (s *Store) ListVaultCubbyhole(ctx context.Context, tenantID, tokenHash, prefix string, now time.Time) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT path FROM vault_cubbyhole
			  WHERE tenant_id = $1 AND token_sha256 = $2 AND (expires_at IS NULL OR expires_at > $3)
			    AND created_at > $3 - interval '24 hours'
			  ORDER BY path`,
			tenantID, tokenHash, now.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				return err
			}
			if strings.HasPrefix(path, prefix) {
				out = append(out, path)
			}
		}
		return rows.Err()
	})
	return out, err
}

// LookupSecretShare reads a share's metadata (never its sealed value) without
// consuming it, for the Vault shim's wrapping lookup. Expired shares report
// not found.
func (s *Store) LookupSecretShare(ctx context.Context, tenantID, tokenHash string, now time.Time) (SecretShare, error) {
	var out SecretShare
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT tenant_id::text, token_sha256, share_id, expires_at, created_at
			   FROM secret_shares WHERE tenant_id = $1 AND token_sha256 = $2 AND expires_at > $3`,
			tenantID, tokenHash, now.UTC()).
			Scan(&out.TenantID, &out.TokenHash, &out.ShareID, &out.ExpiresAt, &out.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SecretShare{}, ErrSecretShareNotFound
	}
	return out, err
}
