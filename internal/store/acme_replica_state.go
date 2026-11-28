// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MintACMENonce records a nonce, by its digest, that any replica may redeem
// once until it expires (P15-L7). A tenant's oldest unredeemed nonce rotates
// out when the live pool reaches its limit. Mints serialize per tenant so the
// limit remains exact across replicas.
func (s *Store) MintACMENonce(ctx context.Context, tenantID, digest string, expires time.Time, limit int) error {
	if tenantID == "" || digest == "" || expires.IsZero() {
		return fmt.Errorf("store: MintACMENonce requires a tenant, digest and expiry (AN-1)")
	}
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('acme-nonce:' || $1, 0))`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_nonces
			WHERE ctid IN (SELECT ctid FROM acme_nonces WHERE tenant_id = $1 AND expires_at <= now() LIMIT 100)`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_finalize_claims
			WHERE ctid IN (SELECT ctid FROM acme_finalize_claims WHERE tenant_id = $1 AND claimed_until <= now() LIMIT 100)`, tenantID); err != nil {
			return err
		}
		if limit > 0 {
			var live int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM acme_nonces
				WHERE tenant_id = $1 AND expires_at > now()`, tenantID).Scan(&live); err != nil {
				return err
			}
			if live >= limit {
				if _, err := tx.Exec(ctx, `DELETE FROM acme_nonces WHERE tenant_id = $1 AND nonce_digest IN
					(SELECT nonce_digest FROM acme_nonces WHERE tenant_id = $1 AND expires_at > now()
					 ORDER BY expires_at, nonce_digest LIMIT $2)`, tenantID, live-limit+1); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO acme_nonces (tenant_id, nonce_digest, expires_at) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, nonce_digest) DO NOTHING`, tenantID, digest, expires.UTC())
		return err
	})
}

// RedeemACMENonce takes a live nonce once, on whichever replica it arrives
// (P15-L7): it reports false for a nonce never minted, already redeemed or
// expired.
func (s *Store) RedeemACMENonce(ctx context.Context, tenantID, digest string) (bool, error) {
	if tenantID == "" || digest == "" {
		return false, fmt.Errorf("store: RedeemACMENonce requires a tenant and digest (AN-1)")
	}
	redeemed := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM acme_nonces WHERE tenant_id = $1 AND nonce_digest = $2 AND expires_at > now()`,
			tenantID, digest)
		if err != nil {
			return err
		}
		redeemed = tag.RowsAffected() == 1
		return nil
	})
	return redeemed, err
}

// ClaimACMEFinalize claims an order's one finalize for holder until until
// (P15-L7): it reports false while another holder's claim is live; a claim
// whose holder stopped expires and may be taken over.
func (s *Store) ClaimACMEFinalize(ctx context.Context, tenantID, orderID, holder string, until time.Time) (bool, error) {
	if tenantID == "" || orderID == "" || holder == "" || until.IsZero() {
		return false, fmt.Errorf("store: ClaimACMEFinalize requires a tenant, order, holder and lease (AN-1)")
	}
	claimed := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO acme_finalize_claims (tenant_id, order_id, holder, claimed_until) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, order_id) DO UPDATE SET holder = EXCLUDED.holder, claimed_until = EXCLUDED.claimed_until
			 WHERE acme_finalize_claims.claimed_until <= now() OR acme_finalize_claims.holder = EXCLUDED.holder`,
			tenantID, orderID, holder, until.UTC())
		if err != nil {
			return err
		}
		claimed = tag.RowsAffected() == 1
		return nil
	})
	return claimed, err
}

// ReleaseACMEFinalize drops holder's claim on an order, so a finalize that
// did not issue can be retried at once on any replica.
func (s *Store) ReleaseACMEFinalize(ctx context.Context, tenantID, orderID, holder string) error {
	if tenantID == "" || orderID == "" || holder == "" {
		return fmt.Errorf("store: ReleaseACMEFinalize requires a tenant, order and holder (AN-1)")
	}
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM acme_finalize_claims WHERE tenant_id = $1 AND order_id = $2 AND holder = $3`,
			tenantID, orderID, holder)
		return err
	})
}
