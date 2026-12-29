// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/firstrun"
)

// Install states and secret statuses held in the install read model.
const (
	InstallUnclaimed = "unclaimed"
	InstallClaimed   = "claimed"

	setupSecretActive     = "active"
	setupSecretSuperseded = "superseded"
	setupSecretConsumed   = "consumed"
)

// SetupSecret is one setup secret's stored record: the hash, never the secret.
type SetupSecret struct {
	SecretID  string
	Hash      string // lowercase hex SHA-256 of the domain tag and the secret
	IssuedAt  time.Time
	ExpiresAt time.Time
	Delivery  string
	Status    string
}

// InstallState is the install's claim state for its default organization.
type InstallState struct {
	TenantID  string
	State     string
	ClaimedAt time.Time
	ClaimedBy string
	// UpdatedAt is when the state last changed: the first boot while unclaimed.
	UpdatedAt time.Time
}

// ApplySetupSecretIssuedTx projects install.setup_secret.issued. A newer
// issuance supersedes any live secret, and an unclaimed install state row is
// created on the first one. After a claim nothing changes: a claimed install
// never holds a live secret again.
func (s *Store) ApplySetupSecretIssuedTx(ctx context.Context, tx pgx.Tx, tenantID string, sec SetupSecret) error {
	if tenantID == "" || sec.SecretID == "" || sec.Hash == "" {
		return errors.New("store: a setup secret needs a tenant, an id and a hash")
	}
	// Serialize projections of one install's secrets: the partial unique index
	// allows a single live secret, so the supersede and the insert take turns.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "install-setup-secret\x1f"+tenantID); err != nil {
		return err
	}
	var claimed bool
	err := tx.QueryRow(ctx, `SELECT state = 'claimed' FROM install_state WHERE tenant_id = $1`, tenantID).Scan(&claimed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if claimed {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = $2, ended_at = $3
		WHERE tenant_id = $1 AND purpose = 'setup' AND status = 'active' AND secret_id <> $4`,
		tenantID, setupSecretSuperseded, sec.IssuedAt.UTC(), sec.SecretID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO setup_secrets (tenant_id, secret_id, secret_hash, issued_at, expires_at, delivery, status)
		VALUES ($1, $2, $3, $4, $5, $6, 'active') ON CONFLICT (tenant_id, secret_id) DO NOTHING`,
		tenantID, sec.SecretID, sec.Hash, sec.IssuedAt.UTC(), sec.ExpiresAt.UTC(), sec.Delivery); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO install_state (tenant_id, state, updated_at) VALUES ($1, 'unclaimed', $2)
		ON CONFLICT (tenant_id) DO NOTHING`, tenantID, sec.IssuedAt.UTC())
	return err
}

// ApplySetupSecretRevokedTx projects install.setup_secret.revoked.
func (s *Store) ApplySetupSecretRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, secretID string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = $3, ended_at = $4
		WHERE tenant_id = $1 AND secret_id = $2 AND status = 'active'`,
		tenantID, secretID, setupSecretSuperseded, at.UTC())
	return err
}

// ApplyInstallClaimedTx projects install.claimed: the install is claimed, the
// claimed secret is consumed and no other secret stays live.
func (s *Store) ApplyInstallClaimedTx(ctx context.Context, tx pgx.Tx, tenantID, secretID, by, claimDigest string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = CASE WHEN secret_id = $2 THEN $3 ELSE $4 END, ended_at = $5
		WHERE tenant_id = $1 AND purpose = 'setup' AND status = 'active'`,
		tenantID, secretID, setupSecretConsumed, setupSecretSuperseded, at.UTC()); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO install_state (tenant_id, state, claimed_at, claimed_by, claim_digest, updated_at)
		VALUES ($1, 'claimed', $2, $3, $4, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET state = 'claimed', claimed_at = EXCLUDED.claimed_at,
		  claimed_by = EXCLUDED.claimed_by, claim_digest = EXCLUDED.claim_digest, updated_at = EXCLUDED.updated_at`,
		tenantID, at.UTC(), by, claimDigest)
	return err
}

// InstallStateFor reads one tenant's install state; found=false means the
// tenant never went through first run.
func (s *Store) InstallStateFor(ctx context.Context, tenantID string) (InstallState, bool, error) {
	var (
		out       InstallState
		claimedAt *time.Time
		found     bool
	)
	err := s.tenantQueryRow(ctx, tenantID, `SELECT tenant_id::text, state, claimed_at, claimed_by, updated_at
		FROM install_state WHERE tenant_id = $1`, []any{tenantID}, func(row pgx.Row) error {
		if err := row.Scan(&out.TenantID, &out.State, &claimedAt, &out.ClaimedBy, &out.UpdatedAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		found = true
		return nil
	})
	if claimedAt != nil {
		out.ClaimedAt = *claimedAt
	}
	return out, found, err
}

// ActiveSetupSecret reads the tenant's live setup secret record, if any.
func (s *Store) ActiveSetupSecret(ctx context.Context, tenantID string) (SetupSecret, bool, error) {
	var (
		out   SetupSecret
		found bool
	)
	err := s.tenantQueryRow(ctx, tenantID, `SELECT secret_id::text, secret_hash, issued_at, expires_at, delivery, status
		FROM setup_secrets WHERE tenant_id = $1 AND purpose = 'setup' AND status = 'active'`, []any{tenantID}, func(row pgx.Row) error {
		if err := row.Scan(&out.SecretID, &out.Hash, &out.IssuedAt, &out.ExpiresAt, &out.Delivery, &out.Status); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		found = true
		return nil
	})
	return out, found, err
}

// SoleTenantID returns the install's only tenant. count is 0, 1 or 2 (two
// means at least two); the ID is set only when count is 1. It is a system
// operation: the tenant registry is not under RLS.
func (s *Store) SoleTenantID(ctx context.Context) (id string, count int, err error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: first run asks whether the install has no tenant, one or several; it reads tenant_id only and stops at two (AN-1 exemption).
		`SELECT tenant_id::text FROM tenants ORDER BY tenant_id LIMIT 2`)
	if err != nil {
		return "", 0, err
	}
	defer rows.Close()
	var first string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return "", 0, err
		}
		if count == 0 {
			first = t
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return "", 0, err
	}
	if count == 1 {
		return first, 1, nil
	}
	return "", count, nil
}

// FirstTenantID returns the install's first registered organization, the one
// first run claims, and false when none exists. It lets the setup status keep
// saying "claimed" after more organizations are registered.
func (s *Store) FirstTenantID(ctx context.Context) (string, bool, error) {
	var id string
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the setup status names the install's first organization; it reads tenant_id only (AN-1 exemption).
		`SELECT tenant_id::text FROM tenants ORDER BY event_seq, tenant_id LIMIT 1`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}

// WithFirstRunLock runs fn while holding a PostgreSQL advisory lock for the
// install's first-run decision, so replicas that start together decide in the
// database, one at a time, and the second sees the first one's result.
func (s *Store) WithFirstRunLock(ctx context.Context, fn func(context.Context) error) error {
	return s.withAdvisoryKey(ctx, "install-first-run", fn)
}

// NormalizeSetupHash lowercases and trims a stored or presented hash.
func NormalizeSetupHash(h string) string { return strings.ToLower(strings.TrimSpace(h)) }

// VerifySetupSecret reports whether presented is the tenant's live, unexpired
// setup secret. Wrong, expired, consumed and superseded secrets all return the
// same false, so a caller can answer them identically. The comparison is
// constant time, and a failure never changes the stored secret. It returns the
// matched record so a claim can name it in install.claimed.
func (s *Store) VerifySetupSecret(ctx context.Context, tenantID string, presented []byte, now time.Time) (SetupSecret, bool, error) {
	active, found, err := s.ActiveSetupSecret(ctx, tenantID)
	if err != nil {
		return SetupSecret{}, false, err
	}
	matched, ok := CheckSetupSecret(active, found, presented, now)
	return matched, ok, nil
}

// CheckSetupSecret is the pure comparison behind VerifySetupSecret: whether
// presented is the live, unexpired secret that active records. When no secret is
// live it does the same hashing work against a fixed value and never matches.
func CheckSetupSecret(active SetupSecret, found bool, presented []byte, now time.Time) (SetupSecret, bool) {
	hash := active.Hash
	if !found {
		hash = firstrun.Hash(make([]byte, firstrun.SecretSymbols)) // same work, never a match
	}
	matches := firstrun.Matches(hash, presented)
	if !found || !matches || now.Before(active.IssuedAt) || !now.Before(active.ExpiresAt) {
		return SetupSecret{}, false
	}
	return active, true
}
