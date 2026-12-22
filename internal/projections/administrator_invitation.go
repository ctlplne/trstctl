// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

const (
	EventAdministratorInvitationIssued   = "auth.local.administrator_invitation.issued"
	EventAdministratorInvitationAccepted = "auth.local.administrator_invitation.accepted"
	// InvitationCredentialFormat separates the invited account's verifier
	// from all versions of the ordinary credential-set event.
	InvitationCredentialFormat = 4
	// RoleInvitationSchema requires an explicit non-administrator role on
	// both events. Only the original schema grants administrator access.
	RoleInvitationSchema = 2
	// OwnRoleInvitationSchema can also grant one of the tenant's own roles, and
	// starts the account with a contact email. The issued event never holds the
	// email: the link carries it, so an unused invitation leaves none behind.
	OwnRoleInvitationSchema = 3
)

// Issuance does not create a tenant member. A fresh interactive administrator
// delegates one invitation, bound to the recipient and the issuer's authority.
type AdministratorInvitationIssued struct {
	ID                   string    `json:"id"`
	IssuerRef            string    `json:"issuer_ref"`
	SubjectRef           string    `json:"subject_ref"`
	IssuerMemberSequence uint64    `json:"issuer_member_sequence"`
	IssuerCredentialID   string    `json:"issuer_credential_id"`
	PolicyDisableID      string    `json:"policy_disable_id"`
	CommandDigest        []byte    `json:"command_digest"`
	CodeHash             []byte    `json:"code_hash"`
	IssuedAt             time.Time `json:"issued_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

// One accepted event consumes the grant, establishes local membership and
// installs the sealed verifier. A catch-up reader cannot observe half a grant.
type AdministratorInvitationAccepted struct {
	AcceptanceDigest []byte    `json:"acceptance_digest"`
	Subject          string    `json:"subject"`
	SealedHash       []byte    `json:"sealed_hash"`
	AcceptedAt       time.Time `json:"accepted_at"`
}

type MemberInvitationIssued struct {
	AdministratorInvitationIssued
	Role string `json:"role"`
}

type MemberInvitationAccepted struct {
	AdministratorInvitationAccepted
	Role string `json:"role"`
}

// OwnRoleInvitationIssued binds one of the tenant's own roles to the
// permissions it had when the administrator chose it.
type OwnRoleInvitationIssued struct {
	MemberInvitationIssued
	RoleDigest []byte `json:"role_digest"`
}

type OwnRoleInvitationAccepted struct {
	MemberInvitationAccepted
	Email string `json:"email"`
}

// InvitationRole normalizes historical admin-only records. A missing role
// in the new format is an error, including during recovery.
func InvitationRole(version int, role string) (string, error) {
	if version == 1 && role == "" {
		return "admin", nil
	}
	if version == RoleInvitationSchema && role != "admin" && authz.LocalInvitationRole(role) {
		return role, nil
	}
	if version == OwnRoleInvitationSchema && (authz.LocalInvitationRole(role) || ValidateTenantCustomRoleName(role) == nil) {
		return role, nil
	}
	return "", store.ErrInvitationUnavailable
}

func (p *Projector) applyAdministratorInvitationTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventAdministratorInvitationIssued:
		var pl OwnRoleInvitationIssued
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		role, err := InvitationRole(schemaVersionOf(e), pl.Role)
		if err != nil {
			return true, err
		}
		return true, p.store.ApplyAdministratorInvitationIssuedTx(ctx, tx, e.TenantID, store.AdministratorInvitation{
			ID: pl.ID, Role: role, RoleDigest: pl.RoleDigest, IssuerRef: pl.IssuerRef, SubjectRef: pl.SubjectRef, IssuerMemberSequence: pl.IssuerMemberSequence,
			IssuerCredentialID: pl.IssuerCredentialID, PolicyDisableID: pl.PolicyDisableID, CommandDigest: pl.CommandDigest,
			CodeHash: pl.CodeHash, IssuedSequence: e.Sequence, IssuedAt: pl.IssuedAt, ExpiresAt: pl.ExpiresAt,
		})
	case EventAdministratorInvitationAccepted:
		var pl OwnRoleInvitationAccepted
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		role, err := InvitationRole(schemaVersionOf(e), pl.Role)
		if err != nil {
			return true, err
		}
		if schemaVersionOf(e) != OwnRoleInvitationSchema {
			pl.Email = ""
		}
		return true, p.applyAcceptedInvitationTx(ctx, tx, e, pl.AdministratorInvitationAccepted, role, pl.Email)
	}
	return false, nil
}

func (p *Projector) applyAcceptedInvitationTx(ctx context.Context, tx pgx.Tx, e events.Event, pl AdministratorInvitationAccepted, role, email string) error {
	name, valid := auth.NormalizeLocalUsername(pl.Subject)
	if !valid || name != pl.Subject || len(pl.SealedHash) == 0 || pl.AcceptedAt.IsZero() {
		return errors.New("incomplete accepted administrator invitation")
	}
	ref := privacy.SubjectRef(e.TenantID, pl.Subject)
	if err := p.store.ApplyAdministratorInvitationAcceptedTx(ctx, tx, e.TenantID, e.ID, ref, role, e.Sequence, pl.AcceptedAt, pl.AcceptanceDigest); err != nil {
		return err
	}
	apply, err := p.store.ShouldApplyTenantMemberEventTx(ctx, tx, e.TenantID, pl.Subject, e.Sequence)
	if err != nil || !apply {
		return err
	}
	if err := p.store.RequireInvitableSubjectTx(ctx, tx, e.TenantID, pl.Subject, ref); err != nil {
		return err
	}
	m := store.TenantMember{TenantID: e.TenantID, Subject: pl.Subject, DisplayName: pl.Subject, Email: email, Roles: []string{role}, Source: "local", CreatedAt: pl.AcceptedAt, UpdatedAt: pl.AcceptedAt, EventSequence: e.Sequence}
	if err := p.store.ApplyTenantMemberUpsertedTx(ctx, tx, m); err != nil {
		return err
	}
	if err := p.store.BindTenantMemberLoginSourceTx(ctx, tx, e.TenantID, pl.Subject, "local", ""); err != nil {
		return err
	}
	return p.store.ApplyLocalCredentialSetTx(ctx, tx, e.TenantID, pl.Subject, store.LocalCredential{SourceSchema: InvitationCredentialFormat, SourceEventID: e.ID, SealedHash: pl.SealedHash, SetAt: pl.AcceptedAt})
}
