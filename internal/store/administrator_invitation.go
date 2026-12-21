// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
)

// AdministratorInvitation records the authority actually used when the grant
// was made. The command checks the same member, credential and policy again
// before accepting the link. Only a digest of the link enters durable state.
type AdministratorInvitation struct {
	ID, IssuerRef, SubjectRef, Role     string
	IssuerMemberSequence                uint64
	IssuerCredentialID, PolicyDisableID string
	CommandDigest, CodeHash             []byte
	IssuedSequence                      uint64
	IssuedAt, ExpiresAt                 time.Time
	AcceptedAt                          *time.Time
	AcceptanceDigest                    []byte
}

var ErrInvitationUnavailable = errors.New("this local invitation is unavailable")

// ErrInvitationSubjectTaken is ErrInvitationUnavailable for a user name that a
// current member, a directory account or an erased member's record holds.
var ErrInvitationSubjectTaken = fmt.Errorf("%w: the user name belongs to an existing member", ErrInvitationUnavailable)

// InvitationCodeHash preserves the original administrator link format.
// Bind limited grants to a separate digest so a pre-upgrade control plane
// sharing this database cannot accept them as administrator links.
func InvitationCodeHash(role string, sum []byte) []byte {
	if role == "admin" {
		return sum
	}
	return crypto.SHA256Sum(append([]byte("trstctl/local-invitation/role/v2\x00"+role+"\x00"), sum...))
}

// ApplyAdministratorInvitationIssuedTx projects an immutable grant. Exact
// retries of a source event succeed. A different grant cannot take its receipt.
func (s *Store) ApplyAdministratorInvitationIssuedTx(ctx context.Context, tx pgx.Tx, tenant string, grant AdministratorInvitation) error {
	if !authz.LocalInvitationRole(grant.Role) {
		return ErrInvitationUnavailable
	}
	args := []any{tenant, grant.ID, grant.IssuerRef, grant.SubjectRef, grant.IssuerMemberSequence,
		grant.IssuerCredentialID, grant.PolicyDisableID, grant.CommandDigest, grant.CodeHash,
		grant.IssuedSequence, grant.IssuedAt.UTC(), grant.ExpiresAt.UTC(), grant.Role}
	tag, err := tx.Exec(ctx, `INSERT INTO administrator_invitations
		(tenant_id,invitation_id,issuer_ref,subject_ref,issuer_member_sequence,issuer_credential_id,
		 policy_disable_id,command_digest,code_hash,issued_sequence,issued_at,expires_at,invited_role)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT DO NOTHING`, args...)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	// Both the UUID and the issuer's original command are unique. After a
	// conflict, only an identical source event may reuse the existing receipt.
	var identical bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM administrator_invitations
		WHERE tenant_id=$1 AND invitation_id=$2 AND issuer_ref=$3 AND subject_ref=$4
		AND issuer_member_sequence=$5 AND issuer_credential_id=$6 AND policy_disable_id=$7
		AND command_digest=$8 AND code_hash=$9 AND issued_sequence=$10
		AND issued_at=$11 AND expires_at=$12 AND invited_role=$13)`, args...).Scan(&identical)
	if err == nil && !identical {
		return ErrInvitationUnavailable
	}
	return err
}

// CurrentAdministratorInvitationTx reads only the newest grant for a subject,
// including an expired or consumed grant. An older link never becomes current.
func (s *Store) CurrentAdministratorInvitationTx(ctx context.Context, tx pgx.Tx, tenant, subjectRef string) (AdministratorInvitation, error) {
	var grant AdministratorInvitation
	err := tx.QueryRow(ctx, `SELECT invitation_id::text,issuer_ref,subject_ref,issuer_member_sequence,issuer_credential_id,
		policy_disable_id,command_digest,code_hash,issued_sequence,issued_at,expires_at,accepted_at,acceptance_digest,invited_role
		FROM administrator_invitations WHERE tenant_id=$1 AND subject_ref=$2
		ORDER BY issued_sequence DESC LIMIT 1 FOR UPDATE`, tenant, subjectRef).
		Scan(&grant.ID, &grant.IssuerRef, &grant.SubjectRef, &grant.IssuerMemberSequence, &grant.IssuerCredentialID,
			&grant.PolicyDisableID, &grant.CommandDigest, &grant.CodeHash, &grant.IssuedSequence, &grant.IssuedAt, &grant.ExpiresAt, &grant.AcceptedAt, &grant.AcceptanceDigest, &grant.Role)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !authz.LocalInvitationRole(grant.Role)) {
		return AdministratorInvitation{}, ErrInvitationUnavailable
	}
	return grant, err
}

// ApplyAdministratorInvitationAcceptedTx records the source event in the same
// transaction as the member and credential. Expiry uses the decision time
// carried by the source so a later restore makes the same decision.
func (s *Store) ApplyAdministratorInvitationAcceptedTx(ctx context.Context, tx pgx.Tx, tenant, id, subjectRef, role string, sequence uint64, at time.Time, digest []byte) error {
	tag, err := tx.Exec(ctx, `UPDATE administrator_invitations AS issued SET accepted_at=$4,accepted_sequence=$5,acceptance_digest=$6
		WHERE tenant_id=$1 AND invitation_id=$2 AND subject_ref=$3 AND invited_role=$7 AND issued_at <= $4 AND $4 < expires_at
		AND NOT EXISTS (SELECT 1 FROM administrator_invitations later
		            WHERE later.tenant_id=issued.tenant_id AND later.subject_ref=issued.subject_ref
		              AND later.issued_sequence > issued.issued_sequence AND later.issued_sequence <= $5)
		AND (accepted_sequence IS NULL OR (accepted_sequence=$5 AND accepted_at=$4 AND acceptance_digest=$6))`,
		tenant, id, subjectRef, at.UTC(), sequence, digest, role)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrInvitationUnavailable
	}
	return err
}

// RequireInvitableSubjectTx is the name rule of an administrator's invitation.
// A new name is free as in RequireNewInvitationSubjectTx. A former local
// account may also be invited again under its exact name: one that holds this
// name's local passphrase and is either offboarded or was re-added through the
// member API without signing in by any method since. An erased member's
// pseudonymous tombstone, a SCIM-owned record and a record bound to another
// sign-in method keep the name. Accepting replaces the old passphrase; the
// offboarding already revoked the account's sessions, tokens and passkeys.
func (s *Store) RequireInvitableSubjectTx(ctx context.Context, tx pgx.Tx, tenant, name, ref string) error {
	var occupied bool
	err := tx.QueryRow(ctx, `SELECT
	    EXISTS (SELECT 1 FROM tenant_member_upsert_commands WHERE tenant_id=$1 AND subject_ref=$2 AND status='pending')
	 OR EXISTS (SELECT 1 FROM tenant_member_offboard_commands WHERE tenant_id=$1 AND subject_ref=$2 AND status='pending')
	 OR EXISTS (SELECT 1 FROM privacy_subject_erasure_preparations WHERE tenant_id=$1 AND subject_ref=$2)
	 OR EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id=$1 AND m.subject_ref=$2
	            AND NOT (m.subject=$3 AND m.scim_identity IS NULL AND m.source <> 'scim'
	                     AND EXISTS (SELECT 1 FROM local_credentials c WHERE c.tenant_id=$1 AND c.subject_ref=$2)
	                     AND (m.status='offboarded' OR (m.status='active' AND m.login_source IS NULL))))
	 OR (EXISTS (SELECT 1 FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$2)
	     AND NOT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id=$1 AND subject_ref=$2))`,
		tenant, ref, name).Scan(&occupied)
	if err == nil && occupied {
		return ErrInvitationSubjectTaken
	}
	return err
}

// RequireNewInvitationSubjectTx checks the pseudonym too, so an erased
// member's tombstone and an existing directory account both reserve the name.
func (s *Store) RequireNewInvitationSubjectTx(ctx context.Context, tx pgx.Tx, tenant, ref string) error {
	var occupied bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id=$1 AND subject_ref=$2)
	    OR EXISTS (SELECT 1 FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$2)
	    OR EXISTS (SELECT 1 FROM tenant_member_upsert_commands WHERE tenant_id=$1 AND subject_ref=$2 AND status='pending')
	    OR EXISTS (SELECT 1 FROM tenant_member_offboard_commands WHERE tenant_id=$1 AND subject_ref=$2 AND status='pending')`, tenant, ref).Scan(&occupied)
	if err == nil && occupied {
		return ErrInvitationUnavailable
	}
	return err
}

// InvitationIssuerTx reads current authority with the two membership command
// locks held. An old local credential can predate event IDs; its set time
// distinguishes it until its next passphrase change writes an event-bound ID.
func (s *Store) InvitationIssuerTx(ctx context.Context, tx pgx.Tx, tenant, ref string) (sequence uint64, credential string, err error) {
	err = tx.QueryRow(ctx, `SELECT m.last_event_sequence,COALESCE(NULLIF(c.source_event_id,''),'legacy/'||c.source_schema::text||'/'||extract(epoch FROM c.set_at)::text)
		FROM tenant_members m JOIN local_credentials c ON c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref
		WHERE m.tenant_id=$1 AND m.subject_ref=$2 AND m.status='active' AND m.login_source='local' AND 'admin'=ANY(m.roles)
		  AND NOT EXISTS (SELECT 1 FROM tenant_member_upsert_commands u WHERE u.tenant_id=m.tenant_id AND u.subject_ref=m.subject_ref AND u.status='pending')
		  AND NOT EXISTS (SELECT 1 FROM tenant_member_offboard_commands d WHERE d.tenant_id=m.tenant_id AND d.subject_ref=m.subject_ref AND d.status='pending')
		FOR SHARE OF m,c`, tenant, ref).Scan(&sequence, &credential)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", ErrInvitationUnavailable
	}
	return sequence, credential, err
}

// CheckAdministratorInvitation is the inexpensive first check before a public
// request may take an Argon2 worker. The command repeats it under its locks.
func (s *Store) CheckAdministratorInvitation(ctx context.Context, tenant, subjectRef, id string, codeHash, digest []byte) (bool, string, error) {
	var retry bool
	var role string
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		grant, err := s.CurrentAdministratorInvitationTx(ctx, tx, tenant, subjectRef)
		if err != nil {
			return err
		}
		if grant.ID != id || !crypto.ConstantTimeEqual(InvitationCodeHash(grant.Role, codeHash), grant.CodeHash) {
			return ErrInvitationUnavailable
		}
		if grant.AcceptedAt != nil {
			if len(digest) == 0 || !crypto.ConstantTimeEqual(grant.AcceptanceDigest, digest) {
				return ErrInvitationUnavailable
			}
			role = grant.Role
			retry = true
			return nil
		}
		now, err := s.TenantDatabaseTimeTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if now.Before(grant.IssuedAt) || !now.Before(grant.ExpiresAt) {
			return ErrInvitationUnavailable
		}
		role = grant.Role
		return nil
	})
	if err != nil {
		return false, "", err
	}
	return retry, role, nil
}
