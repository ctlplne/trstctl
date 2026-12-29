// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The defaults of an organization that has not said how often to ask.
const (
	DefaultSignInCheckInterval = 15 * time.Minute
	DefaultSignInCheckSilence  = time.Hour
)

// SignInCheckSetting is how often the source of a sign-in is asked again, and how
// long a session goes on when it gives no answer.
type SignInCheckSetting struct {
	TenantID          string
	Interval, Silence time.Duration
	SetBy             string
	SetAt             time.Time
}

// SignInCheckSettingFor reads the rule, or the defaults.
func (s *Store) SignInCheckSettingFor(ctx context.Context, tenantID string) (SignInCheckSetting, error) {
	out := SignInCheckSetting{TenantID: tenantID, Interval: DefaultSignInCheckInterval, Silence: DefaultSignInCheckSilence}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var interval, silence int64
		err := tx.QueryRow(ctx, `SELECT interval_seconds, silence_seconds, set_by, set_at
			FROM tenant_sign_in_checks WHERE tenant_id = $1`, tenantID).Scan(&interval, &silence, &out.SetBy, &out.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out.Interval, out.Silence = time.Duration(interval)*time.Second, time.Duration(silence)*time.Second
		}
		return err
	})
	return out, err
}

// ApplySignInCheckSettingTx projects tenant.sign_in_checks.set; the latest stands.
func (s *Store) ApplySignInCheckSettingTx(ctx context.Context, tx pgx.Tx, p SignInCheckSetting) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_sign_in_checks (tenant_id, interval_seconds, silence_seconds, set_by, set_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET interval_seconds = EXCLUDED.interval_seconds,
		  silence_seconds = EXCLUDED.silence_seconds, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
		p.TenantID, int64(p.Interval/time.Second), int64(p.Silence/time.Second), p.SetBy, p.SetAt.UTC())
	return err
}

// ApplyProviderRefusedTx records that the person's source refused them at a time:
// their sessions of that method from before it end, and their own keys rest.
func (s *Store) ApplyProviderRefusedTx(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, method string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE sso_people SET provider_refused_at = GREATEST(coalesce(provider_refused_at, $3), $3)
		WHERE tenant_id = $1 AND subject_ref = $2`, tenantID, subjectRef, at); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE browser_sessions SET revoked_at = coalesce(revoked_at, $4)
		WHERE tenant_id = $1 AND subject_hash = $2 AND auth_method = $3 AND created_at <= $4`,
		tenantID, subjectRef, browserAuthMethod(method), at); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM sign_in_tokens WHERE tenant_id = $1 AND subject_ref = $2 AND method = $3`,
		tenantID, subjectRef, method)
	return err
}

// browserAuthMethod is how browser_sessions names a method: it tells OIDC apart
// and calls every other one "other".
func browserAuthMethod(method string) string {
	if method == "oidc" {
		return "oidc"
	}
	return "other"
}

// ApplyProviderRolesTx records the roles that a later answer of the source gave.
func (s *Store) ApplyProviderRolesTx(ctx context.Context, tx pgx.Tx, tenantID, subjectRef string, roles []string, at time.Time) error {
	if roles == nil {
		roles = []string{}
	}
	_, err := tx.Exec(ctx, `UPDATE sso_people SET roles = $3, roles_from = 'group_rule'
		WHERE tenant_id = $1 AND subject_ref = $2 AND last_signed_in_at <= $4 AND roles_from = 'group_rule'`,
		tenantID, subjectRef, roles, at)
	return err
}

// SignInToken is what one open session needs to ask its source again.
type SignInToken struct {
	TenantID, SessionHash, SubjectRef string
	Method, Origin, Way               string
	Sealed                            []byte
	Roles                             []string
	GroupsFollowed                    bool
	AnsweredAt                        time.Time
	SilentSince                       *time.Time
	NextAskAt                         time.Time
	// ExpiresAt is when the source itself said the token stops, if it said.
	ExpiresAt    *time.Time
	ClaimID      string
	ClaimedUntil time.Time
}

// #nosec G101 -- column names, not a credential (CWE-798)
const signInTokenColumns = `tenant_id::text, session_hash, subject_ref, method, origin, way, sealed, roles, groups_followed,
	answered_at, silent_since, next_ask_at, expires_at, claim_id, claimed_until`

func scanSignInToken(row pgx.Row) (SignInToken, error) {
	var t SignInToken
	err := row.Scan(&t.TenantID, &t.SessionHash, &t.SubjectRef, &t.Method, &t.Origin, &t.Way, &t.Sealed, &t.Roles,
		&t.GroupsFollowed, &t.AnsweredAt, &t.SilentSince, &t.NextAskAt, &t.ExpiresAt, &t.ClaimID, &t.ClaimedUntil)
	return t, err
}

// CreateSignInToken keeps what a new session needs to ask again.
func (s *Store) CreateSignInToken(ctx context.Context, t SignInToken) error {
	return s.WithTenant(ctx, t.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sign_in_tokens (tenant_id, session_hash, subject_ref, method, origin, way, sealed,
			roles, groups_followed, answered_at, next_ask_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			t.TenantID, t.SessionHash, t.SubjectRef, t.Method, t.Origin, t.Way, t.Sealed, signInRoles(t.Roles),
			t.GroupsFollowed, t.AnsweredAt, t.NextAskAt, t.ExpiresAt)
		return err
	})
}

func signInRoles(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// SignInTokenFor returns the token of a session, or nil for a session that asks nobody.
func (s *Store) SignInTokenFor(ctx context.Context, tenantID, sessionHash string) (*SignInToken, error) {
	var out *SignInToken
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		t, err := scanSignInToken(tx.QueryRow(ctx, `SELECT `+signInTokenColumns+`
			FROM sign_in_tokens WHERE tenant_id = $1 AND session_hash = $2`, tenantID, sessionHash))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &t
		}
		return err
	})
	return out, err
}

// ClaimSignInToken reserves the token of a live session for one replica, so that a
// provider that replaces tokens never sees an old one twice. It returns nil when
// another replica holds it or the session ended.
func (s *Store) ClaimSignInToken(ctx context.Context, tenantID, sessionHash, claim string, now time.Time, hold time.Duration) (*SignInToken, error) {
	var out *SignInToken
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		t, err := scanSignInToken(tx.QueryRow(ctx, `UPDATE sign_in_tokens SET claim_id = $3, claimed_until = $5
			WHERE tenant_id = $1 AND session_hash = $2 AND claimed_until <= $4
			  AND EXISTS (SELECT 1 FROM browser_sessions b WHERE b.tenant_id = sign_in_tokens.tenant_id
			      AND b.session_hash = sign_in_tokens.session_hash AND b.revoked_at IS NULL AND b.expires_at > $4)
			RETURNING `+signInTokenColumns, tenantID, sessionHash, claim, now, now.Add(hold)))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &t
		}
		return err
	})
	return out, err
}

// FinishSignInAsk stores the outcome of an ask and releases the claim. It does
// nothing when the claim ran out and another replica took the token.
func (s *Store) FinishSignInAsk(ctx context.Context, t SignInToken) error {
	return s.WithTenant(ctx, t.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE sign_in_tokens SET sealed = $4, roles = $5, groups_followed = $6, answered_at = $7,
			silent_since = $8, next_ask_at = $9, expires_at = $10, claim_id = '', claimed_until = 'epoch'
			WHERE tenant_id = $1 AND session_hash = $2 AND claim_id = $3`,
			t.TenantID, t.SessionHash, t.ClaimID, t.Sealed, signInRoles(t.Roles), t.GroupsFollowed, t.AnsweredAt,
			t.SilentSince, t.NextAskAt, t.ExpiresAt)
		return err
	})
}

// ForgetSignInToken removes the token of one session. Like the session it is working
// state, no record.
func (s *Store) ForgetSignInToken(ctx context.Context, tenantID, sessionHash string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM sign_in_tokens WHERE tenant_id = $1 AND session_hash = $2`, tenantID, sessionHash)
		return err
	})
}

// TenantsWithSignInTokens names the tenants that hold a token to ask with or to remove.
func (s *Store) TenantsWithSignInTokens(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: the background asker needs the tenants that have open sessions.
		`SELECT DISTINCT tenant_id::text FROM sign_in_tokens`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// DueSignInTokens removes the tokens of ended sessions and returns the sessions
// of one tenant that are due to be asked.
func (s *Store) DueSignInTokens(ctx context.Context, tenantID string, now time.Time, limit int) ([]string, error) {
	var due []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sign_in_tokens t WHERE t.tenant_id = $1 AND NOT EXISTS (
			SELECT 1 FROM browser_sessions b WHERE b.tenant_id = t.tenant_id AND b.session_hash = t.session_hash
			AND b.revoked_at IS NULL AND b.expires_at > $2)`, tenantID, now); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT session_hash FROM sign_in_tokens
			WHERE tenant_id = $1 AND next_ask_at <= $2 AND claimed_until <= $2 ORDER BY next_ask_at LIMIT $3`, tenantID, now, limit)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return due, err
}

// SignInAnswer is when a person's source was asked last and what it said.
type SignInAnswer struct {
	SubjectRef, Method, Way, Answer, Detail string
	AskedAt                                 time.Time
}

// RecordSignInAnswer keeps the latest answer about one person.
func (s *Store) RecordSignInAnswer(ctx context.Context, tenantID string, a SignInAnswer) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sign_in_answers (tenant_id, subject_ref, method, way, answer, detail, asked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, subject_ref) DO UPDATE SET method = EXCLUDED.method, way = EXCLUDED.way,
			  answer = EXCLUDED.answer, detail = EXCLUDED.detail, asked_at = EXCLUDED.asked_at
			WHERE sign_in_answers.asked_at <= EXCLUDED.asked_at`,
			tenantID, a.SubjectRef, a.Method, a.Way, a.Answer, truncateRunes(a.Detail, 500), a.AskedAt)
		return err
	})
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// SignInAnswers returns the latest answers about these people, by subject reference.
func (s *Store) SignInAnswers(ctx context.Context, tenantID string, subjectRefs []string) (map[string]SignInAnswer, error) {
	out := map[string]SignInAnswer{}
	err := s.tenantQuery(ctx, tenantID, `SELECT subject_ref, method, way, answer, detail, asked_at FROM sign_in_answers
		WHERE tenant_id = $1 AND subject_ref = ANY($2)`, []any{tenantID, subjectRefs}, func(rows pgx.Rows) error {
		for rows.Next() {
			var a SignInAnswer
			if err := rows.Scan(&a.SubjectRef, &a.Method, &a.Way, &a.Answer, &a.Detail, &a.AskedAt); err != nil {
				return err
			}
			out[a.SubjectRef] = a
		}
		return rows.Err()
	})
	return out, err
}

// LatestSignInAnswer returns the newest answer of the tenant's sources for a
// method, and how many open sessions of it wait for an answer now.
func (s *Store) LatestSignInAnswer(ctx context.Context, tenantID, method string) (*SignInAnswer, int, error) {
	var out *SignInAnswer
	var waiting int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var a SignInAnswer
		err := tx.QueryRow(ctx, `SELECT subject_ref, method, way, answer, detail, asked_at FROM sign_in_answers
			WHERE tenant_id = $1 AND method = $2 ORDER BY asked_at DESC LIMIT 1`, tenantID, method).
			Scan(&a.SubjectRef, &a.Method, &a.Way, &a.Answer, &a.Detail, &a.AskedAt)
		if err == nil {
			out = &a
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM sign_in_tokens WHERE tenant_id = $1 AND silent_since IS NOT NULL`, tenantID).Scan(&waiting)
	})
	return out, waiting, err
}

// SilentSignInSessions counts, per tenant, the open sessions whose source gives no answer.
func (s *Store) SilentSignInSessions(ctx context.Context, tenantID string) (int, *time.Time, error) {
	var n int
	var since *time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), min(silent_since) FROM sign_in_tokens
			WHERE tenant_id = $1 AND silent_since IS NOT NULL`, tenantID).Scan(&n, &since)
	})
	return n, since, err
}

// HasSCIMMembers reports whether a member was created through SCIM.
func (s *Store) HasSCIMMembers(ctx context.Context, tenantID string) (bool, error) {
	var has bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_members
			WHERE tenant_id = $1 AND scim_identity IS NOT NULL)`, tenantID).Scan(&has)
	})
	return has, err
}
