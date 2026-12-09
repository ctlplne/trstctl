// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
)

var ErrPasskeyRegistrationConflict = errors.New("passkey registration changed; start again")

// LocalPasskey binds one authenticator to one local member at one relying
// party. SealedVerifier authenticates the complete original registration.
type LocalPasskey struct {
	RegistrationSequence uint64
	RPID                 string
	CredentialID         []byte
	UserHandle           []byte
	SealedVerifier       []byte
	SourceEventID        string
	Counter              uint32
	RegisteredAt         time.Time
}

func (s *Store) PasskeyRegistrationHandle(ctx context.Context, tenant, subject, rp string) ([]byte, error) {
	var handle []byte
	err := s.tenantQueryRow(ctx, tenant, `SELECT user_handle FROM local_passkey_accounts
		WHERE tenant_id=$1 AND rp_id=$2 AND subject_ref=$3`, []any{tenant, rp, privacy.SubjectRef(tenant, subject)}, func(row pgx.Row) error { return row.Scan(&handle) })
	if errors.Is(err, pgx.ErrNoRows) {
		// Two first enrollments can start simultaneously. Only the one whose
		// handle is established first can finish; a later begin reuses it.
		return crypto.RandomBytes(32)
	}
	return handle, err
}

// CheckPasskeyRegistrationTx runs before appending a registration event. The
// caller holds the member lock. The credential lock also serializes two
// different members attempting to register the same authenticator.
func (s *Store) CheckPasskeyRegistrationTx(ctx context.Context, tx pgx.Tx, tenant, subject string, key LocalPasskey) error {
	ref := privacy.SubjectRef(tenant, subject)
	if err := s.LockLocalPasskeySubjectTx(ctx, tx, tenant, subject); err != nil {
		return err
	}
	lock := "webauthn-credential/" + tenant + "/" + key.RPID + "/" + base64.RawURLEncoding.EncodeToString(key.CredentialID)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lock); err != nil {
		return err
	}
	var sameHandle, credentialExists, localCredential bool
	var count int
	err := tx.QueryRow(ctx, `SELECT
		NOT EXISTS(SELECT 1 FROM local_passkey_accounts WHERE tenant_id=$1 AND rp_id=$2 AND subject_ref=$3 AND user_handle<>$4),
		EXISTS(SELECT 1 FROM local_passkeys WHERE tenant_id=$1 AND rp_id=$2 AND credential_id=$5),
		EXISTS(SELECT 1 FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$3),
		(SELECT count(*) FROM local_passkeys WHERE tenant_id=$1 AND rp_id=$2 AND subject_ref=$3)`, tenant, key.RPID, ref, key.UserHandle, key.CredentialID).Scan(&sameHandle, &credentialExists, &localCredential, &count)
	if err != nil {
		return err
	}
	if !sameHandle || credentialExists || !localCredential || count >= 16 {
		return ErrPasskeyRegistrationConflict
	}
	return nil
}

// ApplyLocalPasskeyRegisteredTx projects the public indices and the protected
// verifier. Reapplying an event may not replace a later verifier or account.
func (s *Store) ApplyLocalPasskeyRegisteredTx(ctx context.Context, tx pgx.Tx, tenant, subject string, key LocalPasskey) error {
	ref := privacy.SubjectRef(tenant, subject)
	if subject == "" || len(key.UserHandle) != 32 || len(key.CredentialID) == 0 || len(key.SealedVerifier) == 0 || key.SourceEventID == "" || key.RegisteredAt.IsZero() || key.RegistrationSequence == 0 {
		return errors.New("incomplete local passkey registration")
	}
	if err := s.LockLocalPasskeySubjectTx(ctx, tx, tenant, subject); err != nil {
		return err
	}
	var obsolete bool
	sequence := strconv.FormatUint(key.RegistrationSequence, 10)
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM local_passkey_revocations
		WHERE tenant_id=$1 AND subject_ref=$2 AND revoked_through >= $3::bigint)`, tenant, ref, sequence).Scan(&obsolete); err != nil {
		return err
	}
	if obsolete {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO local_passkey_accounts(tenant_id,rp_id,subject_ref,user_handle)
		VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tenant, key.RPID, ref, key.UserHandle); err != nil {
		return err
	}
	var current []byte
	if err := tx.QueryRow(ctx, `SELECT user_handle FROM local_passkey_accounts WHERE tenant_id=$1 AND rp_id=$2 AND subject_ref=$3`, tenant, key.RPID, ref).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPasskeyRegistrationConflict
		}
		return err
	}
	if !bytes.Equal(current, key.UserHandle) {
		return ErrPasskeyRegistrationConflict
	}
	tag, err := tx.Exec(ctx, `INSERT INTO local_passkeys(tenant_id,rp_id,subject_ref,credential_id,sealed_verifier,source_event_id,signature_count,registered_at,registration_sequence)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::bigint) ON CONFLICT DO NOTHING`,
		tenant, key.RPID, ref, key.CredentialID, key.SealedVerifier, key.SourceEventID, int64(key.Counter), key.RegisteredAt.UTC(), sequence)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var original bool
	err = tx.QueryRow(ctx, `SELECT source_event_id=$5 AND subject_ref=$3 FROM local_passkeys WHERE tenant_id=$1 AND rp_id=$2 AND credential_id=$4`, tenant, key.RPID, ref, key.CredentialID, key.SourceEventID).Scan(&original)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPasskeyRegistrationConflict
	}
	if err != nil {
		return err
	}
	if !original {
		return ErrPasskeyRegistrationConflict
	}
	return nil
}

// LocalPasskeyForAssertionTx only resolves a currently active, locally bound
// member. The caller rechecks membership under its lock before issuing a session.
func (s *Store) LocalPasskeyForAssertionTx(ctx context.Context, tx pgx.Tx, tenant, rp string, id []byte) (string, LocalPasskey, bool, error) {
	var subject string
	key := LocalPasskey{RPID: rp, CredentialID: bytes.Clone(id)}
	err := tx.QueryRow(ctx, `SELECT m.subject,a.user_handle,k.sealed_verifier,k.source_event_id,k.signature_count,k.registered_at,k.registration_sequence
		FROM local_passkeys k JOIN local_passkey_accounts a USING(tenant_id,rp_id,subject_ref)
		JOIN tenant_members m USING(tenant_id,subject_ref)
		WHERE k.tenant_id=$1 AND k.rp_id=$2 AND k.credential_id=$3 AND m.status='active' AND m.login_source='local'`, tenant, rp, id).
		Scan(&subject, &key.UserHandle, &key.SealedVerifier, &key.SourceEventID, &key.Counter, &key.RegisteredAt, &key.RegistrationSequence)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", LocalPasskey{}, false, nil
	}
	return subject, key, err == nil, err
}

// ApplyLocalPasskeyUsedTx advances only the original registration, including
// when projection sees an older synced-authenticator count after a newer one.
func (s *Store) ApplyLocalPasskeyUsedTx(ctx context.Context, tx pgx.Tx, tenant, rp, registration string, id []byte, counter uint32) error {
	_, err := tx.Exec(ctx, `UPDATE local_passkeys SET signature_count=GREATEST(signature_count,$5)
		WHERE tenant_id=$1 AND rp_id=$2 AND credential_id=$3 AND source_event_id=$4`, tenant, rp, id, registration, int64(counter))
	return err
}

// RevokeLocalPasskeysTx is a projection of a specific recovery, offboarding
// or erasure event. A late duplicate removes only older registrations.
func (s *Store) RevokeLocalPasskeysTx(ctx context.Context, tx pgx.Tx, tenant, ref string, seq uint64) error {
	if seq == 0 {
		return errors.New("passkey revocation requires the source event sequence")
	}
	if err := lockPasskeySubjectRef(ctx, tx, tenant, ref); err != nil {
		return err
	}
	cutoff := strconv.FormatUint(seq, 10)
	if _, err := tx.Exec(ctx, `INSERT INTO local_passkey_revocations(tenant_id,subject_ref,revoked_through)
		VALUES($1,$2,$3::bigint) ON CONFLICT(tenant_id,subject_ref) DO UPDATE SET
		revoked_through=GREATEST(local_passkey_revocations.revoked_through,EXCLUDED.revoked_through)`, tenant, ref, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM local_passkeys WHERE tenant_id=$1 AND subject_ref=$2 AND registration_sequence<=$3::bigint`, tenant, ref, cutoff); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM local_passkey_accounts a WHERE tenant_id=$1 AND subject_ref=$2 AND NOT EXISTS
		(SELECT 1 FROM local_passkeys k WHERE k.tenant_id=$1 AND k.rp_id=a.rp_id AND k.subject_ref=$2)`, tenant, ref)
	return err
}

// Erasure only retains the pseudonym. Both registration and retirement must
// lock that same identity before checking or advancing the revocation sequence.
func lockPasskeySubjectRef(ctx context.Context, tx pgx.Tx, tenant, ref string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "webauthn-subject/"+tenant+"/"+ref)
	return err
}

// LockLocalPasskeySubjectTx takes the membership projection and privacy locks
// in the same order as registration, offboarding and erased-member replay.
func (s *Store) LockLocalPasskeySubjectTx(ctx context.Context, tx pgx.Tx, tenant, subject string) error {
	if err := lockTenantMemberProjection(ctx, tx, tenant, subject); err != nil {
		return err
	}
	return lockPasskeySubjectRef(ctx, tx, tenant, privacy.SubjectRef(tenant, subject))
}

// RequirePasskeySessionTx checks the same durable row as browser sign-in.
// A concurrent logout takes its write lock either before or after enrollment.
func (s *Store) RequirePasskeySessionTx(ctx context.Context, tx pgx.Tx, tenant, subject, sessionHash string, freshUntil time.Time) error {
	var live bool
	err := tx.QueryRow(ctx, `SELECT true FROM browser_sessions WHERE tenant_id=$1 AND subject_hash=$2 AND session_hash=$3
		AND revoked_at IS NULL AND expires_at>clock_timestamp() AND $4::timestamptz>clock_timestamp() FOR SHARE`, tenant, privacy.SubjectRef(tenant, subject), sessionHash, freshUntil).Scan(&live)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPasskeyChallengeUnavailable
	}
	return err
}

// LocalPasskeyRegistrationActive prevents a session authenticated by a retired
// key from reviving after a reset or a later rehire.
func (s *Store) LocalPasskeyRegistrationActive(ctx context.Context, tenant, subject, registration string) (bool, error) {
	var active bool
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		var err error
		active, err = s.LocalPasskeyRegistrationActiveTx(ctx, tx, tenant, subject, registration)
		return err
	})
	return active, err
}

func (s *Store) LocalPasskeyRegistrationActiveTx(ctx context.Context, tx pgx.Tx, tenant, subject, registration string) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM local_passkeys WHERE tenant_id=$1 AND subject_ref=$2 AND source_event_id=$3)`, tenant, privacy.SubjectRef(tenant, subject), registration).Scan(&active)
	return active, err
}

func (s *Store) LocalPasskeyIDs(ctx context.Context, tenant, subject, rp string) ([][]byte, error) {
	var ids [][]byte
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT credential_id FROM local_passkeys WHERE tenant_id=$1 AND subject_ref=$2 AND rp_id=$3
			ORDER BY registered_at,source_event_id LIMIT 16`, tenant, privacy.SubjectRef(tenant, subject), rp)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	return ids, err
}

// HasLocalPasskey reports a single public sign-in method flag at this RP.
func (s *Store) HasLocalPasskey(ctx context.Context, tenant, rp string) (bool, error) {
	var anyKey bool
	err := s.tenantQueryRow(ctx, tenant, `SELECT EXISTS(SELECT 1 FROM local_passkeys k JOIN tenant_members m USING(tenant_id,subject_ref)
		WHERE k.tenant_id=$1 AND k.rp_id=$2 AND m.login_source='local' AND m.status='active')`, []any{tenant, rp}, func(row pgx.Row) error { return row.Scan(&anyKey) })
	return anyKey, err
}
