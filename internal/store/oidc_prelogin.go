// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrOIDCPreLoginNotFound means no live sign-in start matches: it never
// existed, it expired, or its answer was already used.
var ErrOIDCPreLoginNotFound = errors.New("store: OIDC pre-login state not found")

// OIDCPreLoginCapacityError is returned when too many sign-ins are waiting,
// in total or from one source. RetryAfter is when the earliest one ends.
type OIDCPreLoginCapacityError struct {
	RetryAfter time.Duration
}

func (e OIDCPreLoginCapacityError) Error() string {
	return "OIDC pre-login store is over capacity"
}

// OIDCPreLogin is a started sign-in. It holds digests only: the browser keeps
// the ID, state, nonce and verifier, and a stolen row finishes nothing.
type OIDCPreLogin struct {
	IDDigest        []byte
	StateDigest     []byte
	NonceDigest     []byte
	VerifierDigest  []byte
	UserAgentDigest []byte
	ClientIP        string
	ReturnTo        string
	// Reauth marks a sign-in that asked the provider to authenticate the
	// person again; the callback then needs an auth_time no earlier than StartedAt.
	Reauth    bool
	StartedAt time.Time
	ExpiresAt time.Time
}

// CreateOIDCPreLogin keeps a started sign-in for ttl on the database clock, so
// that every replica agrees on when it ends. It refuses with
// OIDCPreLoginCapacityError above maxTotal waiting sign-ins or maxPerSource
// from one client: an IPv4 address, or an IPv6 /64, which one customer line has
// as a whole.
func (s *Store) CreateOIDCPreLogin(ctx context.Context, p OIDCPreLogin, ttl time.Duration, maxTotal, maxPerSource int) error {
	return s.WithTenant(ctx, oidcAuthPartition, func(tx pgx.Tx) error {
		if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
			return err
		}
		// One lock serializes the capacity check across replicas.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('oidc-prelogin', 0))`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_prelogin_states WHERE tenant_id = $1 AND expires_at <= statement_timestamp()`,
			oidcAuthPartition); err != nil {
			return err
		}
		var total, source int
		var earliestTotal, earliestSource *time.Time
		var now time.Time
		const sameSource = `CASE WHEN client_ip ~ '^[0-9a-f]*:[0-9a-f:.]*$'
			THEN client_ip::inet <<= NULLIF($3, '')::inet ELSE client_ip = $2 END`
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE `+sameSource+`),
			min(expires_at), min(expires_at) FILTER (WHERE `+sameSource+`), statement_timestamp()
			FROM oidc_prelogin_states WHERE tenant_id = $1`, oidcAuthPartition, p.ClientIP, ipv6Network(p.ClientIP)).
			Scan(&total, &source, &earliestTotal, &earliestSource, &now); err != nil {
			return fmt.Errorf("store: count OIDC pre-login states: %w", err)
		}
		var retryAfter time.Duration
		if total >= maxTotal && earliestTotal != nil {
			retryAfter = max(retryAfter, earliestTotal.Sub(now))
		}
		if source >= maxPerSource && earliestSource != nil {
			retryAfter = max(retryAfter, earliestSource.Sub(now))
		}
		if total >= maxTotal || source >= maxPerSource {
			return OIDCPreLoginCapacityError{RetryAfter: max(retryAfter, time.Second)}
		}
		_, err := tx.Exec(ctx, `INSERT INTO oidc_prelogin_states
			(tenant_id, id_digest, state_digest, nonce_digest, verifier_digest, user_agent_digest,
			 client_ip, return_to, reauth, started_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, statement_timestamp(),
			        statement_timestamp() + make_interval(secs => $10))`,
			oidcAuthPartition, p.IDDigest, p.StateDigest, p.NonceDigest, p.VerifierDigest, p.UserAgentDigest,
			p.ClientIP, p.ReturnTo, p.Reauth, ttl.Seconds())
		return err
	})
}

// ipv6Network is the /64 of an IPv6 address, and nothing for any other source.
func ipv6Network(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	return netip.PrefixFrom(addr.WithZone(""), 64).Masked().String()
}

// ConsumeOIDCPreLogin deletes and returns the sign-in start with this ID
// digest in one statement, so two replicas cannot both accept one answer. An
// expired start is reported as not found.
func (s *Store) ConsumeOIDCPreLogin(ctx context.Context, idDigest []byte) (OIDCPreLogin, error) {
	var p OIDCPreLogin
	err := s.WithTenant(ctx, oidcAuthPartition, func(tx pgx.Tx) error {
		if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
			return err
		}
		var live bool
		err := tx.QueryRow(ctx, `DELETE FROM oidc_prelogin_states WHERE tenant_id = $1 AND id_digest = $2
			RETURNING state_digest, nonce_digest, verifier_digest, user_agent_digest, client_ip, return_to,
			          reauth, started_at, expires_at, expires_at > statement_timestamp()`,
			oidcAuthPartition, idDigest).
			Scan(&p.StateDigest, &p.NonceDigest, &p.VerifierDigest, &p.UserAgentDigest, &p.ClientIP, &p.ReturnTo,
				&p.Reauth, &p.StartedAt, &p.ExpiresAt, &live)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !live) {
			return ErrOIDCPreLoginNotFound
		}
		return err
	})
	if err != nil {
		return OIDCPreLogin{}, err
	}
	p.IDDigest = idDigest
	return p, nil
}
