// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/tenancy"
)

// LocalCredential is one local sign-in credential: the Argon2id hash as the
// auth.local.credential.set event carries it (sealed since schema 2). It is keyed by the
// tenant-bound pseudonymous subject reference, so the table holds no user name.
type LocalCredential struct {
	// SourceSchema selects the verifier format recorded by the event. SourceEventID
	// is required by schema 3 and authenticates that exact event during opening.
	SourceSchema  int
	SourceEventID string
	Hash          string
	SealedHash    []byte
	SetAt         time.Time
	ChangeDigest  string
}

// Revision identifies the verifier used for one successful proof. Migrated rows
// can predate event IDs. Their first replacement always has its own event ID.
func (c LocalCredential) Revision() string {
	if c.SourceEventID != "" {
		return c.SourceEventID
	}
	if c.SetAt.IsZero() {
		return ""
	}
	return fmt.Sprintf("legacy/%d/%d", c.SourceSchema, c.SetAt.UnixMicro())
}

var ErrLocalCredentialChanged = errors.New("the local sign-in credential changed")

// LocalCredentialRevisionTx reads only public source metadata, never verifier bytes.
func (s *Store) LocalCredentialRevisionTx(ctx context.Context, tx pgx.Tx, tenant, ref string) (string, error) {
	var c LocalCredential
	err := tx.QueryRow(ctx, `SELECT source_event_id,source_schema,set_at FROM local_credentials
 WHERE tenant_id=$1 AND subject_ref=$2`, tenant, ref).Scan(&c.SourceEventID, &c.SourceSchema, &c.SetAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return c.Revision(), err
}

// ValidSource checks that the recorded event format agrees with its verifier.
func (c LocalCredential) ValidSource() bool {
	switch c.SourceSchema {
	case 1:
		return c.Hash != "" && len(c.SealedHash) == 0
	case 2:
		return c.Hash == "" && len(c.SealedHash) != 0
	case 3, 4, 5:
		return c.Hash == "" && len(c.SealedHash) != 0 && c.SourceEventID != ""
	default:
		return false
	}
}

// Failure scopes of the ephemeral local_signin_attempts table.
const (
	LocalScopeClaimSource = "claim_source"
	LocalScopeClaimGlobal = "claim_global"
	LocalScopeLoginSource = "login_source"
	LocalScopeAccount     = "account"
	// LocalScopeAccountPair is the sign-in backoff of one account from one device
	// or one source network (key: account reference, "|", "d" or "n", "|", id).
	LocalScopeAccountPair = "account_pair"
	// LocalScopeAccountBudget is the account's cookieless budget: the real
	// verifications that sign-ins without a device cookie have spent across all
	// networks in the current window. (The stored scope keeps its original name so
	// no migration is needed.)
	LocalScopeAccountBudget = "account_global"
	LocalScopeSummaryClaim  = "summary_claim"
	LocalScopeSummaryLogin  = "summary_login"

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
func (s *Store) ApplyLocalCredentialSetTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, c LocalCredential) error {
	if tenantID == "" || subject == "" || !c.ValidSource() {
		return errors.New("store: a local credential needs a tenant, a subject and a verifier matching its source event")
	}
	if c.SealedHash == nil {
		c.SealedHash = []byte{}
	}
	ref := privacy.SubjectRef(tenantID, subject)
	// A new credential supersedes the account's outstanding reset link: a link
	// issued for the old passphrase must not outlive its change. The lock is the
	// one the reset's own consumption takes, so the two take turns.
	if err := s.LockInstallClaimTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = $3, ended_at = $4
		WHERE tenant_id = $1 AND purpose = 'reset' AND status = 'active' AND subject_ref = $2`,
		tenantID, ref, setupSecretSuperseded, c.SetAt.UTC()); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO local_credentials (tenant_id, subject_ref, hash, sealed_hash, set_at, change_digest, source_schema, source_event_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, subject_ref) DO UPDATE SET hash = EXCLUDED.hash, sealed_hash = EXCLUDED.sealed_hash,
		  set_at = EXCLUDED.set_at, change_digest = EXCLUDED.change_digest,
      source_schema = EXCLUDED.source_schema, source_event_id = EXCLUDED.source_event_id`,
		tenantID, ref, c.Hash, c.SealedHash, c.SetAt.UTC(), c.ChangeDigest, c.SourceSchema, c.SourceEventID)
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
	err := s.tenantQueryRow(ctx, tenantID, `SELECT hash, sealed_hash, set_at, change_digest, source_schema, source_event_id FROM local_credentials
		WHERE tenant_id = $1 AND subject_ref = $2`,
		[]any{tenantID, privacy.SubjectRef(tenantID, subject)}, func(row pgx.Row) error {
			if err := row.Scan(&out.Hash, &out.SealedHash, &out.SetAt, &out.ChangeDigest, &out.SourceSchema, &out.SourceEventID); err != nil {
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

// LocalSignInTenant locates the installation claim, then reads the credential
// presence under that tenant's RLS policy. A large registry or an imported
// tenant's earlier creation time cannot displace the first administrator.
func (s *Store) LocalSignInTenant(ctx context.Context) (string, bool, error) {
	if _, pooled := tenancy.CurrentRouter().(tenancy.PooledRouter); pooled {
		rows, err := s.pool.Query(ctx,
			//trstctl:system-query — before any tenant is known, the system lookup reads up to two registered claim-owner IDs. Credentials stay inside the owning tenant's RLS context.
			`SELECT t.tenant_id::text FROM install_state i JOIN tenants t ON t.tenant_id=i.tenant_id WHERE i.state='claimed' LIMIT 2`)
		if err != nil {
			return "", false, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(ids) != 1 {
			return "", false, err
		}
		claimed, present, err := s.localClaimAuthority(ctx, ids[0])
		return ids[0], claimed && present, err
	}

	// Routed tenants can keep install_state in a dedicated PostgreSQL schema.
	// Walk registry pages by primary key. Each authority read uses its route.
	const pageSize = 256
	var after *string
	var owner string
	for {
		rows, err := s.pool.Query(ctx,
			//trstctl:system-query — the cross-tenant registry lists tenant IDs only. Each claim and credential check uses the registered tenant's RLS context and schema.
			`SELECT tenant_id::text FROM tenants WHERE ($1::uuid IS NULL OR tenant_id>$1) ORDER BY tenant_id LIMIT $2`, after, pageSize)
		if err != nil {
			return "", false, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", false, err
		}
		for _, id := range ids {
			claimed, _, err := s.localClaimAuthority(ctx, id)
			if err != nil {
				return "", false, err
			}
			if claimed {
				if owner != "" {
					return "", false, nil
				}
				owner = id
			}
		}
		if len(ids) < pageSize {
			break
		}
		after = &ids[len(ids)-1]
	}
	if owner == "" {
		return "", false, nil
	}
	claimed, present, err := s.localClaimAuthority(ctx, owner)
	return owner, claimed && present, err
}

func (s *Store) localClaimAuthority(ctx context.Context, id string) (claimed, present bool, err error) {
	err = s.tenantQueryRow(ctx, id, `SELECT
 EXISTS (SELECT 1 FROM install_state WHERE tenant_id=$1 AND state='claimed'),
 EXISTS (SELECT 1 FROM local_credentials WHERE tenant_id=$1)`, []any{id}, func(row pgx.Row) error { return row.Scan(&claimed, &present) })
	return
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
		FROM setup_secrets WHERE tenant_id = $1 AND purpose = 'setup' AND status = 'active'`, tenantID).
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

// LocalVerifyOutcome is how a verification that BeginLocalVerification reserved
// ended.
type LocalVerifyOutcome int

const (
	// LocalVerifyFailed: the passphrase was wrong (or the member may not sign in).
	LocalVerifyFailed LocalVerifyOutcome = iota
	// LocalVerifySucceeded: the right passphrase.
	LocalVerifySucceeded
	// LocalVerifyAbandoned: the check could not be made (key custody was
	// unavailable). It counts as nothing: the reservation is released and a
	// cookieless attempt's budget unit is given back.
	LocalVerifyAbandoned
)

// BeginLocalVerification atomically decides whether one sign-in attempt may
// verify the real credential, and reserves the verification.
//
// pairKey names the counter being judged. For a device holder it is the account
// from one device; for everyone else (cookieless true) it is the account from one
// source network. The attempt may not verify the real hash while that pair is in
// backoff or another request of the pair is already verifying (the reservation
// lasts hold).
//
// Every cookieless attempt of one account, from any network, also spends one unit
// of the account's single cookieless budget: budgetLimit real verifications in
// budgetWindow (a fixed window that starts at its first use). When the budget is
// spent, cookieless attempts get the stand-in, a correct passphrase included,
// until the window ends. A device holder never spends or consults that budget,
// so no other client's failures can refuse it. It does the same database work for
// every account name, known or not.
func (s *Store) BeginLocalVerification(ctx context.Context, tenantID, accountKey, pairKey string, cookieless bool, now time.Time, hold, budgetWindow time.Duration, budgetLimit int) (bool, error) {
	real := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := sweepLocalAttempts(ctx, tx, tenantID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, $2, $3, 0, $4, $4) ON CONFLICT (tenant_id, scope, key) DO NOTHING`,
			tenantID, LocalScopeAccountPair, pairKey, now.UTC()); err != nil {
			return err
		}
		var failures int
		var blocked *time.Time
		if err := tx.QueryRow(ctx, `SELECT failures, blocked_until FROM local_signin_attempts
			WHERE tenant_id = $1 AND scope = $2 AND key = $3 FOR UPDATE`,
			tenantID, LocalScopeAccountPair, pairKey).Scan(&failures, &blocked); err != nil {
			return err
		}
		// The budget row exists for every account name, and is locked only by the
		// attempts that spend it, so cookieless attempts count one at a time.
		if _, err := tx.Exec(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, $2, $3, 0, $4, $4) ON CONFLICT (tenant_id, scope, key) DO NOTHING`,
			tenantID, LocalScopeAccountBudget, accountKey, now.UTC()); err != nil {
			return err
		}
		lock := ""
		if cookieless {
			lock = " FOR UPDATE"
		}
		var spent int
		var started time.Time
		if err := tx.QueryRow(ctx, `SELECT failures, window_started_at FROM local_signin_attempts
			WHERE tenant_id = $1 AND scope = $2 AND key = $3`+lock,
			tenantID, LocalScopeAccountBudget, accountKey).Scan(&spent, &started); err != nil {
			return err
		}
		if !started.Add(budgetWindow).After(now) {
			spent, started = 0, now
		}
		switch {
		case blocked != nil && blocked.After(now):
			return nil
		case cookieless && spent >= budgetLimit:
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET blocked_until = $4, updated_at = $5
			WHERE tenant_id = $1 AND scope = $2 AND key = $3`,
			tenantID, LocalScopeAccountPair, pairKey, now.Add(hold).UTC(), now.UTC()); err != nil {
			return err
		}
		if cookieless {
			if _, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET failures = $4, window_started_at = $5, updated_at = $6
				WHERE tenant_id = $1 AND scope = $2 AND key = $3`,
				tenantID, LocalScopeAccountBudget, accountKey, spent+1, started.UTC(), now.UTC()); err != nil {
				return err
			}
		}
		real = true
		return nil
	})
	return real, err
}

// FinishLocalVerification records the outcome of a verification that
// BeginLocalVerification reserved. A success forgets the pair's failures. A
// failure counts toward the pair's backoff (LocalAccountBackoff). An abandoned
// verification (the check could not be made) releases the reservation and gives
// a cookieless attempt's budget unit back, and counts as nothing.
func (s *Store) FinishLocalVerification(ctx context.Context, tenantID, accountKey, pairKey string, cookieless bool, outcome LocalVerifyOutcome, now time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		switch outcome {
		case LocalVerifySucceeded:
			_, err := tx.Exec(ctx, `DELETE FROM local_signin_attempts WHERE tenant_id = $1 AND scope = $2 AND key = $3`,
				tenantID, LocalScopeAccountPair, pairKey)
			return err
		case LocalVerifyAbandoned:
			if _, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET blocked_until = NULL
				WHERE tenant_id = $1 AND scope = $2 AND key = $3`, tenantID, LocalScopeAccountPair, pairKey); err != nil {
				return err
			}
			if cookieless {
				_, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET failures = GREATEST(failures - 1, 0)
					WHERE tenant_id = $1 AND scope = $2 AND key = $3`, tenantID, LocalScopeAccountBudget, accountKey)
				return err
			}
			return nil
		}
		var failures int
		if err := tx.QueryRow(ctx, `INSERT INTO local_signin_attempts (tenant_id, scope, key, failures, window_started_at, updated_at)
			VALUES ($1, $2, $3, 1, $4, $4)
			ON CONFLICT (tenant_id, scope, key) DO UPDATE SET failures = local_signin_attempts.failures + 1, updated_at = $4
			RETURNING failures`, tenantID, LocalScopeAccountPair, pairKey, now.UTC()).Scan(&failures); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE local_signin_attempts SET blocked_until = $4
			WHERE tenant_id = $1 AND scope = $2 AND key = $3`,
			tenantID, LocalScopeAccountPair, pairKey, now.Add(LocalAccountBackoff(failures)).UTC())
		return err
	})
}

// ClearLocalAccountState forgets every sign-in counter of one account: its
// per-device and per-network backoffs and its cookieless budget. It never touches
// another account's counters or the per-network sign-in throttle, which is not
// the account's to clear. It is the host-side recovery's reset and the reset
// link's clean-up.
func (s *Store) ClearLocalAccountState(ctx context.Context, tenantID, accountKey string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error { return clearLocalAccountStateTx(ctx, tx, tenantID, accountKey) })
}

func clearLocalAccountStateTx(ctx context.Context, tx pgx.Tx, tenantID, accountKey string) error {
	_, err := tx.Exec(ctx, `DELETE FROM local_signin_attempts WHERE tenant_id = $1 AND (
			(scope IN ('account', 'account_global') AND key = $2)
			OR (scope = 'account_pair' AND starts_with(key, $2 || '|')))`, tenantID, accountKey)
	return err
}

// FinishLocalCredentialRecovery handles a retry from a client or an older
// server which committed the verifier before it could finish session cleanup.
func (s *Store) FinishLocalCredentialRecovery(ctx context.Context, tenant, subject, revision string, reset bool, now time.Time) error {
	return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := s.LockInstallClaimTx(ctx, tx, tenant); err != nil {
			return err
		}
		ref := privacy.SubjectRef(tenant, subject)
		current, err := s.LocalCredentialRevisionTx(ctx, tx, tenant, ref)
		if err != nil {
			return err
		}
		if current == "" || current != revision {
			return ErrLocalCredentialChanged
		}
		return s.FinishLocalCredentialRecoveryTx(ctx, tx, tenant, ref, revision, reset, now)
	})
}

// FinishLocalCredentialRecoveryTx runs with the install lock held. The receipt,
// counter cleanup and session revocation commit together for this revision.
func (s *Store) FinishLocalCredentialRecoveryTx(ctx context.Context, tx pgx.Tx, tenant, ref, revision string, reset bool, now time.Time) error {
	receipt := crypto.SHA256Hex([]byte("trstctl/local-recovery/v1\x00" + ref + "\x00" + revision))
	updated, err := tx.Exec(ctx, `INSERT INTO local_credential_recovery_receipts (tenant_id,recovery_hash)
 SELECT tenant_id,$3 FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$2 AND change_digest<>''
 ON CONFLICT DO NOTHING`, tenant, ref, receipt)
	if err != nil || updated.RowsAffected() == 0 {
		return err
	}
	if reset {
		err = clearLocalAccountStateTx(ctx, tx, tenant, ref)
	} else {
		_, err = tx.Exec(ctx, `DELETE FROM local_signin_attempts WHERE tenant_id=$1 AND scope='account' AND key=$2`, tenant, ref)
	}
	if err != nil {
		return err
	}
	return s.RevokeBrowserSessionsBySubjectTx(ctx, tx, tenant, ref, now)
}

// ApplyLocalResetIssuedTx projects auth.local.reset_link.issued: a one-time
// reset secret (its hash) for one account, superseding any live reset secret.
func (s *Store) ApplyLocalResetIssuedTx(ctx context.Context, tx pgx.Tx, tenantID, secretID, subject, hash string, issuedAt, expiresAt time.Time) error {
	if tenantID == "" || secretID == "" || subject == "" || hash == "" {
		return errors.New("store: a reset secret needs a tenant, an id, a subject and a hash")
	}
	if err := s.LockInstallClaimTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = $2, ended_at = $3
		WHERE tenant_id = $1 AND purpose = 'reset' AND status = 'active' AND secret_id <> $4`,
		tenantID, setupSecretSuperseded, issuedAt.UTC(), secretID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO setup_secrets (tenant_id, secret_id, secret_hash, issued_at, expires_at, delivery, status, purpose, subject_ref)
		VALUES ($1, $2, $3, $4, $5, 'host', 'active', 'reset', $6) ON CONFLICT (tenant_id, secret_id) DO NOTHING`,
		tenantID, secretID, hash, issuedAt.UTC(), expiresAt.UTC(), privacy.SubjectRef(tenantID, subject))
	return err
}

// LocalGrantLinkConsumedTx verifies the original link's purpose, account and
// lifetime at the decision time. A completed grant remains consumed after a
// later credential change, so duplicate delivery cannot restore its verifier.
func (s *Store) LocalGrantLinkConsumedTx(ctx context.Context, tx pgx.Tx, tenant, id, purpose, subjectRef string, at time.Time) (bool, error) {
	var consumed bool
	err := tx.QueryRow(ctx, `SELECT status='consumed' AND ended_at=$5 FROM setup_secrets
		WHERE tenant_id=$1 AND secret_id=$2 AND purpose=$3 AND subject_ref=$4
		AND issued_at<=$5 AND expires_at>$5`, tenant, id, purpose, subjectRef, at.UTC()).Scan(&consumed)
	return consumed, err
}

// ApplyLocalResetConsumedTx projects auth.local.reset_link.consumed.
func (s *Store) ApplyLocalResetConsumedTx(ctx context.Context, tx pgx.Tx, tenantID, secretID string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE setup_secrets SET status = $3, ended_at = $4
		WHERE tenant_id = $1 AND secret_id = $2 AND purpose = 'reset' AND status = 'active'`,
		tenantID, secretID, setupSecretConsumed, at.UTC())
	return err
}

// LocalResetSecret is the live reset secret's record: the hash, never the secret.
type LocalResetSecret struct {
	SetupSecret
	SubjectRef string
}

// ActiveLocalResetSecretTx reads the tenant's live reset secret inside the caller's transaction.
func (s *Store) ActiveLocalResetSecretTx(ctx context.Context, tx pgx.Tx, tenantID string) (LocalResetSecret, bool, error) {
	var out LocalResetSecret
	err := tx.QueryRow(ctx, `SELECT secret_id::text, secret_hash, issued_at, expires_at, delivery, status, subject_ref
		FROM setup_secrets WHERE tenant_id = $1 AND purpose = 'reset' AND status = 'active'`, tenantID).
		Scan(&out.SecretID, &out.Hash, &out.IssuedAt, &out.ExpiresAt, &out.Delivery, &out.Status, &out.SubjectRef)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalResetSecret{}, false, nil
	}
	return out, err == nil, err
}

// ActiveLocalResetSecret reads the tenant's live reset secret record.
func (s *Store) ActiveLocalResetSecret(ctx context.Context, tenantID string) (out LocalResetSecret, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var e error
		out, found, e = s.ActiveLocalResetSecretTx(ctx, tx, tenantID)
		return e
	})
	return out, found, err
}

// ConsumedLocalResetSecret locates the presented link independently of clock
// ties. The caller also checks the active credential's exact command digest.
func (s *Store) ConsumedLocalResetSecret(ctx context.Context, tenantID, subject, codeHash string) (out SetupSecret, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		e := tx.QueryRow(ctx, `SELECT secret_id::text, secret_hash, issued_at, expires_at, delivery, status
			FROM setup_secrets WHERE tenant_id = $1 AND purpose = 'reset' AND status = $2 AND subject_ref = $3 AND secret_hash=$4
			ORDER BY ended_at DESC NULLS LAST LIMIT 1`,
			tenantID, setupSecretConsumed, privacy.SubjectRef(tenantID, subject), codeHash).
			Scan(&out.SecretID, &out.Hash, &out.IssuedAt, &out.ExpiresAt, &out.Delivery, &out.Status)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		found = e == nil
		return e
	})
	return out, found, err
}
