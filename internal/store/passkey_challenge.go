// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
)

var (
	ErrPasskeyChallengeUnavailable = errors.New("the passkey request expired or was already used; start again")
	ErrPasskeyCommandConflict      = errors.New("the passkey request identifier was used with different parameters")
	ErrPasskeyChallengeCapacity    = errors.New("too many active passkey requests; try again after a request expires")
)

// Binding identifies the signed-in registration session or a login browser's
// random flow secret by its digest. The browser holds the original value.
type PasskeyScope struct {
	Purpose string
	Binding []byte
	Subject string
	RPID    string
	Origin  string
}

type PasskeyChallenge struct {
	ID         string
	Nonce      []byte
	UserHandle []byte
	ExpiresAt  time.Time
}

func (b PasskeyScope) subjectRef(tenant string) string {
	if b.Subject == "" {
		return ""
	}
	return privacy.SubjectRef(tenant, b.Subject)
}

func (b PasskeyScope) valid() bool {
	if len(b.Binding) != 32 || len(b.RPID) == 0 || len(b.RPID) > 253 || len(b.Origin) == 0 || len(b.Origin) > 1024 {
		return false
	}
	switch b.Purpose {
	case "register":
		return len(b.Subject) > 0 && len(b.Subject) <= 256
	case "login":
		return b.Subject == ""
	}
	return false
}

// BeginPasskeyChallenge returns the original fresh challenge on an exact retry.
// A tenant has separate admission budgets for anonymous login and registration.
func (s *Store) BeginPasskeyChallenge(ctx context.Context, tenant string, scope PasskeyScope, command string, userHandle []byte) (PasskeyChallenge, error) {
	var ch PasskeyChallenge
	id, err := uuid.Parse(command)
	if err != nil || id == uuid.Nil || command != id.String() || !scope.valid() || (scope.Purpose == "register" && len(userHandle) != 32) || (scope.Purpose == "login" && userHandle != nil) {
		return ch, errors.New("invalid passkey request")
	}
	err = s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "webauthn-challenges/"+tenant+"/"+scope.Purpose); err != nil {
			return err
		}
		var same, available bool
		err := tx.QueryRow(ctx, `SELECT id::text,nonce,user_handle,expires_at,subject_ref=$5 AND rp_id=$6 AND origin=$7,
			NOT spent AND expires_at>clock_timestamp() FROM webauthn_challenges
			WHERE tenant_id=$1 AND purpose=$2 AND binding=$3 AND command_id=$4`,
			tenant, scope.Purpose, scope.Binding, command, scope.subjectRef(tenant), scope.RPID, scope.Origin).Scan(&ch.ID, &ch.Nonce, &ch.UserHandle, &ch.ExpiresAt, &same, &available)
		if err == nil {
			if !same {
				return ErrPasskeyCommandConflict
			}
			if !available {
				return ErrPasskeyChallengeUnavailable
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM webauthn_challenges WHERE tenant_id=$1 AND purpose=$2 AND expires_at<=statement_timestamp()`, tenant, scope.Purpose); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_challenges WHERE tenant_id=$1 AND purpose=$2`, tenant, scope.Purpose).Scan(&count); err != nil {
			return err
		}
		const maxPerTenantAndPurpose = 1024
		if count >= maxPerTenantAndPurpose {
			return ErrPasskeyChallengeCapacity
		}
		ch.Nonce, err = crypto.RandomBytes(32)
		if err != nil {
			return err
		}
		ch.ID = uuid.NewString()
		ch.UserHandle = userHandle
		return tx.QueryRow(ctx, `INSERT INTO webauthn_challenges(tenant_id,id,purpose,binding,command_id,subject_ref,rp_id,origin,user_handle,nonce)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING expires_at`, tenant, ch.ID, scope.Purpose, scope.Binding, command, scope.subjectRef(tenant), scope.RPID, scope.Origin, userHandle, ch.Nonce).Scan(&ch.ExpiresAt)
	})
	if err != nil {
		return PasskeyChallenge{}, err
	}
	return ch, nil
}

// TakePasskeyChallengeTx locks one live challenge in the caller's command
// transaction. Verification and consumption commit together. A second worker
// that waited for the lock rechecks the spent flag and cannot act again.
func (s *Store) TakePasskeyChallengeTx(ctx context.Context, tx pgx.Tx, tenant string, scope PasskeyScope, id string) (PasskeyChallenge, error) {
	if !scope.valid() {
		return PasskeyChallenge{}, ErrPasskeyChallengeUnavailable
	}
	parsed, err := uuid.Parse(id)
	if err != nil || parsed == uuid.Nil || parsed.String() != id {
		return PasskeyChallenge{}, ErrPasskeyChallengeUnavailable
	}
	var ch PasskeyChallenge
	ch.ID = id
	err = tx.QueryRow(ctx, `SELECT nonce,user_handle,expires_at FROM webauthn_challenges
		WHERE tenant_id=$1 AND id=$2 AND purpose=$3 AND binding=$4 AND rp_id=$5 AND origin=$6 AND subject_ref=$7
		AND NOT spent AND expires_at>clock_timestamp() FOR UPDATE`, tenant, id, scope.Purpose, scope.Binding, scope.RPID, scope.Origin, scope.subjectRef(tenant)).Scan(&ch.Nonce, &ch.UserHandle, &ch.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return PasskeyChallenge{}, ErrPasskeyChallengeUnavailable
	}
	if err != nil {
		return PasskeyChallenge{}, err
	}
	// Acquire the short-lived authority before the caller can emit a source
	// event. A failed verification rolls back this update with the transaction.
	tag, err := tx.Exec(ctx, `UPDATE webauthn_challenges SET spent=true WHERE tenant_id=$1 AND id=$2 AND NOT spent AND expires_at>clock_timestamp()`, tenant, id)
	if err != nil {
		return PasskeyChallenge{}, err
	}
	if tag.RowsAffected() != 1 {
		return PasskeyChallenge{}, ErrPasskeyChallengeUnavailable
	}
	return ch, nil
}
