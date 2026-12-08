// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
)

// LocalCredential is one local sign-in credential: the Argon2id hash exactly as
// the auth.local.credential.set event carries it. It is keyed by the
// tenant-bound pseudonymous subject reference, so the table holds no user name.
type LocalCredential struct {
	Hash         string
	SetAt        time.Time
	ChangeDigest string
}

// Failure scopes of the ephemeral local_signin_attempts table.
const (
	LocalScopeClaimSource  = "claim_source"
	LocalScopeClaimGlobal  = "claim_global"
	LocalScopeLoginSource  = "login_source"
	LocalScopeAccount      = "account"
	LocalScopeSummaryClaim = "summary_claim"
	LocalScopeSummaryLogin = "summary_login"

	// localAttemptRetention is how long an idle counter row is kept.
	localAttemptRetention = 24 * time.Hour
	// LocalBackoffCap is the longest per-account backoff.
	LocalBackoffCap = 15 * time.Minute
)

// LocalFreeFailures is how many consecutive failed sign-ins for one account
// cost nothing: a mistyped passphrase or two must not make its owner wait. The
// per-network throttle still counts them.
const LocalFreeFailures = 2

// LocalAccountBackoff is the wait after the nth consecutive failed sign-in for
// one account: none for the first LocalFreeFailures, then 1, 2, 4 ... minutes,
// never more than LocalBackoffCap. It is a delay, never a lock: the next
// attempt after it is judged on its own.
func LocalAccountBackoff(failures int) time.Duration {
	failures -= LocalFreeFailures
	if failures < 1 {
		return 0
	}
	if failures > 5 {
		return LocalBackoffCap
	}
	d := time.Minute << (failures - 1)
	if d > LocalBackoffCap {
		d = LocalBackoffCap
	}
	return d
}

// ApplyLocalCredentialSetTx projects auth.local.credential.set: the subject's
// credential is this hash from now on.
func (s *Store) ApplyLocalCredentialSetTx(ctx context.Context, tx pgx.Tx, tenantID, subject, hash, changeDigest string, setAt time.Time) error {
	if tenantID == "" || subject == "" || hash == "" {
		return errors.New("store: a local credential needs a tenant, a subject and a hash")
	}
	_, err := tx.Exec(ctx, `INSERT INTO local_credentials (tenant_id, subject_ref, hash, set_at, change_digest)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, subject_ref) DO UPDATE SET hash = EXCLUDED.hash,
		  set_at = EXCLUDED.set_at, change_digest = EXCLUDED.change_digest`,
		tenantID, privacy.SubjectRef(tenantID, subject), hash, setAt.UTC(), changeDigest)
	return err
}

// ApplyLocalCredentialRemovedTx projects auth.local.credential.removed.
func (s *Store) ApplyLocalCredentialRemovedTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
	_, err := tx.Exec(ctx, `DELETE FROM local_credentials WHERE tenant_id = $1 AND subject_ref = $2`,
		tenantID, privacy.SubjectRef(tenantID, subject))
	return err
}

// LocalCredentialFor reads the subject's local credential.
func (s *Store) LocalCredentialFor(ctx context.Context, tenantID, subject string) (LocalCredential, bool, error) {
	var (
		out   LocalCredential
		found bool
	)
	err := s.tenantQueryRow(ctx, tenantID, `SELECT hash, set_at, change_digest FROM local_credentials
		WHERE tenant_id = $1 AND subject_ref = $2`,
		[]any{tenantID, privacy.SubjectRef(tenantID, subject)}, func(row pgx.Row) error {
			if err := row.Scan(&out.Hash, &out.SetAt, &out.ChangeDigest); err != nil {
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

// LocalSignInTenant returns the install's only tenant when it holds at least
// one local credential: the one place local sign-in can happen. Every other
// shape (no tenant, several tenants, no credential) is ok=false.
func (s *Store) LocalSignInTenant(ctx context.Context) (string, bool, error) {
	id, count, err := s.SoleTenantID(ctx)
	if err != nil || count != 1 {
		return "", false, err
	}
	var present bool
	err = s.tenantQueryRow(ctx, id, `SELECT EXISTS (SELECT 1 FROM local_credentials WHERE tenant_id = $1)`,
		[]any{id}, func(row pgx.Row) error { return row.Scan(&present) })
	if err != nil {
		return "", false, err
	}
	return id, present, nil
}

// LockInstallClaimTx takes the transaction-scoped advisory lock that every
// change of the install's setup secrets takes (ApplySetupSecretIssuedTx), so a
// claim and a restart's re-issuance take turns and the claim sees the secret
// that is really live.
func (s *Store) LockInstallClaimTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "install-setup-secret\x1f"+tenantID)
	return err
}

// InstallClaimStateTx reads the install state and its claim digest inside the
// caller's transaction. found=false means the tenant never went through first run.
func (s *Store) InstallClaimStateTx(ctx context.Context, tx pgx.Tx, tenantID string) (state string, claimDigest string, found bool, err error) {
	err = tx.QueryRow(ctx, `SELECT state, claim_digest FROM install_state WHERE tenant_id = $1`, tenantID).Scan(&state, &claimDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return state, claimDigest, true, nil
}

// InstallClaimState reads the install state and its claim digest.
func (s *Store) InstallClaimState(ctx context.Context, tenantID string) (state, claimDigest string, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var e error
		state, claimDigest, found, e = s.InstallClaimStateTx(ctx, tx, tenantID)
		return e
	})
	return state, claimDigest, found, err
}

// ActiveSetupSecretTx reads the live setup secret record inside the caller's transaction.
func (s *Store) ActiveSetupSecretTx(ctx context.Context, tx pgx.Tx, tenantID string) (SetupSecret, bool, error) {
	var out SetupSecret
	err := tx.QueryRow(ctx, `SELECT secret_id::text, secret_hash, issued_at, expires_at, delivery, status
		FROM setup_secrets WHERE tenant_id = $1 AND status = 'active'`, tenantID).
		Scan(&out.SecretID, &out.Hash, &out.IssuedAt, &out.ExpiresAt, &out.Delivery, &out.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return SetupSecret{}, false, nil
	}
	if err != nil {
		return SetupSecret{}, false, err
	}
	return out, true, nil
}

// LocalSigninBlockedUntil reports when a counter's block ends. The zero time
// means it is not blocked.
func (s *Store) LocalSigninBlockedUntil(ctx context.Context, tenantID, scope, key string, now time.Time) (time.Time, error) {
	var until *time.Time
	err := s.tenantQueryRow(ctx, tenantID, `SELECT blocked_until FROM local_signin_attempts
		WHERE tenant_id = $1 AND scope = $2 AND key = $3 AND blocked_until > $4`,
		[]any{tenantID, scope, key, now.UTC()}, func(row pgx.Row) error {
			if err := row.Scan(&until); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			return nil
		})
	if err != nil || until == nil {
		return time.Time{}, err
	}
	return *until, nil
}

// NoteLocalSigninFailure counts one failure in a fixed window and blocks the
// counter until the window ends once limit failures are in it. It returns the
// block's end, or the zero time while under the limit. Rows idle for a day are
// swept on the way, so the table stays bounded by recent traffic.
func (s *Store) NoteLocalSigninFailure(ctx context.Context, tenantID, scope, key string, now time.Time, window time.Duration, limit int) (time.Time, error) {
	var blocked time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := sweepLocalAttempts(ctx, tx, tenantID, now); err != nil {
			return err
		}
		var failures int
		var started time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, $2, $3, 1, $4, $4)
			ON CONFLICT (tenant_id, scope, key) DO UPDATE SET
			  failures = CASE WHEN local_signin_attempts.window_started_at + make_interval(secs => $5) <= $4
			                  THEN 1 ELSE local_signin_attempts.failures + 1 END,
			  window_started_at = CASE WHEN local_signin_attempts.window_started_at + make_interval(secs => $5) <= $4
			                  THEN $4 ELSE local_signin_attempts.window_started_at END,
			  blocked_until = CASE WHEN local_signin_attempts.window_started_at + make_interval(secs => $5) <= $4
			                  THEN NULL ELSE local_signin_attempts.blocked_until END,
			  updated_at = $4
			RETURNING failures, window_started_at`,
			tenantID, scope, key, now.UTC(), window.Seconds()).Scan(&failures, &started); err != nil {
			return err
		}
		if failures < limit {
			return nil
		}
		blocked = started.Add(window)
		_, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET blocked_until = $4
			WHERE tenant_id = $1 AND scope = $2 AND key = $3`, tenantID, scope, key, blocked.UTC())
		return err
	})
	return blocked, err
}

// NoteLocalAccountFailure counts one consecutive failed sign-in of an existing
// account and sets its backoff (LocalAccountBackoff). It returns the end of the
// backoff.
func (s *Store) NoteLocalAccountFailure(ctx context.Context, tenantID, key string, now time.Time) (time.Time, error) {
	var blocked time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := sweepLocalAttempts(ctx, tx, tenantID, now); err != nil {
			return err
		}
		var failures int
		if err := tx.QueryRow(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, 'account', $2, 1, $3, $3)
			ON CONFLICT (tenant_id, scope, key) DO UPDATE SET
			  failures = local_signin_attempts.failures + 1, updated_at = $3
			RETURNING failures`, tenantID, key, now.UTC()).Scan(&failures); err != nil {
			return err
		}
		blocked = now.Add(LocalAccountBackoff(failures))
		_, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET blocked_until = $3
			WHERE tenant_id = $1 AND scope = 'account' AND key = $2`, tenantID, key, blocked.UTC())
		return err
	})
	return blocked, err
}

// ClearLocalSigninFailures forgets one counter (a successful sign-in).
func (s *Store) ClearLocalSigninFailures(ctx context.Context, tenantID, scope, key string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM local_signin_attempts WHERE tenant_id = $1 AND scope = $2 AND key = $3`,
			tenantID, scope, key)
		return err
	})
}

// TakeLocalSigninFailureSummary adds one failure to the summary counter of
// scope (LocalScopeSummaryClaim or LocalScopeSummaryLogin) and says whether a
// summary event is due: at most one claim per interval wins, atomically, and
// receives the count since the last one. A failure is never an event on its own.
func (s *Store) TakeLocalSigninFailureSummary(ctx context.Context, tenantID, scope string, now time.Time, every time.Duration) (count int, since time.Time, due bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var failures int
		var started time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, $2, '', 1, $3, $3)
			ON CONFLICT (tenant_id, scope, key) DO UPDATE SET failures = local_signin_attempts.failures + 1, updated_at = $3
			RETURNING failures, window_started_at`, tenantID, scope, now.UTC()).Scan(&failures, &started); err != nil {
			return err
		}
		if now.Sub(started) < every {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET failures = 0, window_started_at = $3
			WHERE tenant_id = $1 AND scope = $2 AND key = ''`, tenantID, scope, now.UTC()); err != nil {
			return err
		}
		count, since, due = failures, started, true
		return nil
	})
	return count, since, due, err
}

func sweepLocalAttempts(ctx context.Context, tx pgx.Tx, tenantID string, now time.Time) error {
	_, err := tx.Exec(ctx, `DELETE FROM local_signin_attempts WHERE tenant_id = $1 AND updated_at < $2 AND scope NOT IN ('summary_claim', 'summary_login')`,
		tenantID, now.Add(-localAttemptRetention).UTC())
	return err
}
