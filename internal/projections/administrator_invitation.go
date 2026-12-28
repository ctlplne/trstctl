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
	// The member invitation types hold what the administrator types cannot say to the last
	// release: a role that it does not know, or a former account that is invited again. It
	// skips a type that it does not know.
	EventMemberInvitationIssued   = "auth.local.member_invitation.issued"
	EventMemberInvitationAccepted = "auth.local.member_invitation.accepted"
	// The provider invitation types carry the link that a managed-service provider made for
	// the first administrator of its customer. An older program does not know them, so it
	// neither records the link nor the account.
	EventProviderInvitationIssued    = "auth.local.provider_invitation.issued"
	EventProviderInvitationAccepted  = "auth.local.provider_invitation.accepted"
	EventProviderInvitationWithdrawn = "auth.local.provider_invitation.withdrawn"
	// InvitationCredentialFormat separates the invited account's verifier
	// from all versions of the ordinary credential-set event.
	InvitationCredentialFormat = 4
	// RoleInvitationSchema requires an explicit non-administrator role on
	// both events. Only the original schema grants administrator access.
	RoleInvitationSchema = 2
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
	// Email is the contact address that the link carried. The issued event never holds it,
	// so an unused invitation leaves none behind.
	Email string `json:"email,omitempty"`
}

type MemberInvitationIssued struct {
	AdministratorInvitationIssued
	Role string `json:"role"`
}

type MemberInvitationAccepted struct {
	AdministratorInvitationAccepted
	Role string `json:"role"`
}

// OwnRoleInvitationIssued is the payload of a member invitation. The digest binds one of the
// tenant's own roles to the permissions it had when the administrator chose it; a built-in
// role has none.
type OwnRoleInvitationIssued struct {
	MemberInvitationIssued
	RoleDigest []byte `json:"role_digest,omitempty"`
}

// ProviderInvitationIssued is a provider's link. Operator is the person at the provider who
// made it, as the customer reads it in its history.
type ProviderInvitationIssued struct {
	AdministratorInvitationIssued
	Operator string `json:"operator"`
}

// ProviderInvitationWithdrawn takes an unused link of a provider back.
type ProviderInvitationWithdrawn struct {
	ID       string    `json:"id"`
	Operator string    `json:"operator"`
	At       time.Time `json:"at"`
}

// ReleasedInvitationRole reports a built-in role that the last release accepts in the
// administrator invitation types.
func ReleasedInvitationRole(role string) bool {
	switch role {
	case "viewer", "auditor", "operator", "ra-officer", "admin":
		return true
	}
	return false
}

// InvitationRole normalizes historical admin-only records. A missing role
// in a later format is an error, including during recovery.
func InvitationRole(eventType string, version int, role string) (string, error) {
	switch eventType {
	case EventAdministratorInvitationIssued, EventAdministratorInvitationAccepted:
		if version == 1 && role == "" {
			return "admin", nil
		}
		if version == RoleInvitationSchema && role != "admin" && ReleasedInvitationRole(role) {
			return role, nil
		}
	case EventProviderInvitationIssued, EventProviderInvitationAccepted:
		if version == 1 && (role == "" || role == "admin") {
			return "admin", nil
		}
	case EventMemberInvitationIssued, EventMemberInvitationAccepted:
		if version == 1 && (authz.LocalInvitationRole(role) || ValidateTenantCustomRoleName(role) == nil) {
			return role, nil
		}
	}
	return "", store.ErrInvitationUnavailable
}

func (p *Projector) applyAdministratorInvitationTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventAdministratorInvitationIssued, EventMemberInvitationIssued, EventProviderInvitationIssued:
		var pl OwnRoleInvitationIssued
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		role, err := InvitationRole(e.Type, schemaVersionOf(e), pl.Role)
		if err != nil {
			return true, err
		}
		return true, p.store.ApplyAdministratorInvitationIssuedTx(ctx, tx, e.TenantID, store.AdministratorInvitation{
			ID: pl.ID, Role: role, RoleDigest: pl.RoleDigest, IssuerRef: pl.IssuerRef, SubjectRef: pl.SubjectRef, IssuerMemberSequence: pl.IssuerMemberSequence,
			IssuerCredentialID: pl.IssuerCredentialID, PolicyDisableID: pl.PolicyDisableID, CommandDigest: pl.CommandDigest,
			CodeHash: pl.CodeHash, IssuedSequence: e.Sequence, IssuedAt: pl.IssuedAt, ExpiresAt: pl.ExpiresAt,
		})
	case EventProviderInvitationWithdrawn:
		var pl ProviderInvitationWithdrawn
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyProviderInvitationWithdrawnTx(ctx, tx, e.TenantID, pl.ID, pl.At)
	case EventAdministratorInvitationAccepted, EventMemberInvitationAccepted, EventProviderInvitationAccepted:
		var pl MemberInvitationAccepted
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		role, err := InvitationRole(e.Type, schemaVersionOf(e), pl.Role)
		if err != nil {
			return true, err
		}
		return true, p.applyAcceptedInvitationTx(ctx, tx, e, pl.AdministratorInvitationAccepted, role)
	}
	return false, nil
}

func (p *Projector) applyAcceptedInvitationTx(ctx context.Context, tx pgx.Tx, e events.Event, pl AdministratorInvitationAccepted, role string) error {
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
	m := store.TenantMember{TenantID: e.TenantID, Subject: pl.Subject, DisplayName: pl.Subject, Email: pl.Email, Roles: []string{role}, Source: "local", CreatedAt: pl.AcceptedAt, UpdatedAt: pl.AcceptedAt, EventSequence: e.Sequence}
	if err := p.store.ApplyTenantMemberUpsertedTx(ctx, tx, m); err != nil {
		return err
	}
	if err := p.store.BindTenantMemberLoginSourceTx(ctx, tx, e.TenantID, pl.Subject, "local", ""); err != nil {
		return err
	}
	return p.store.ApplyLocalCredentialSetTx(ctx, tx, e.TenantID, pl.Subject, store.LocalCredential{SourceSchema: InvitationCredentialFormat, SourceEventID: e.ID, SealedHash: pl.SealedHash, SetAt: pl.AcceptedAt})
}
