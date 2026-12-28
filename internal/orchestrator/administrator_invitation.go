// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type IssueAdministratorInvitationInput struct {
	// Role is built in or one of the tenant's own. Email is where notices for
	// the new account go; the caller puts it in the link.
	Tenant, Issuer, Subject, Role, Email                         string
	IdempotencyKey, SessionHash, SessionRegistrationID, PolicyID string
	FreshUntil                                                   time.Time
	LinkKey                                                      []byte
}

type AdministratorInvitationLink struct {
	ID        string
	Code      []byte
	ExpiresAt time.Time
}

func (o *Orchestrator) lockInvitationMembers(ctx context.Context, tx pgx.Tx, tenant, issuerRef, subjectRef string) error {
	refs := []string{issuerRef, subjectRef}
	slices.Sort(refs)
	for _, ref := range refs {
		if err := o.store.LockTenantMemberSubjectRefTx(ctx, tx, tenant, ref); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) IssueAdministratorInvitation(ctx context.Context, in IssueAdministratorInvitationInput) (AdministratorInvitationLink, error) {
	var result AdministratorInvitationLink
	name, valid := auth.NormalizeLocalUsername(in.Subject)
	if _, err := projections.InvitationRole(projections.EventMemberInvitationIssued, 1, in.Role); err != nil || in.Tenant == "" || in.Issuer == "" || !valid || name != in.Subject || authz.SameEmergencyPrincipal(in.Issuer, in.Subject) ||
		in.IdempotencyKey == "" || len(in.IdempotencyKey) > 200 || in.SessionHash == "" || len(in.LinkKey) < 32 {
		return result, store.ErrInvitationUnavailable
	}
	issuer := privacy.SubjectRef(in.Tenant, in.Issuer)
	subject := privacy.SubjectRef(in.Tenant, in.Subject)
	digest := crypto.SHA256Sum([]byte("trstctl/invite-issue/v1\x00" + in.Tenant + "\x00" + issuer + "\x00" + in.IdempotencyKey))
	eventID := "invite-" + hex.EncodeToString(digest)
	err := o.withTenantCommand(ctx, in.Tenant, func(ctx context.Context, tx pgx.Tx) error {
		policy, err := o.store.LockLocalSigninPolicyTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		if !policy.Enabled || policy.LastDisabledID != in.PolicyID {
			return store.ErrLocalSigninDisabled
		}
		if err = o.lockInvitationMembers(ctx, tx, in.Tenant, issuer, subject); err != nil {
			return err
		}
		if o.authority.TwoPeople {
			if err = o.store.LockWhoMayDecideTx(ctx, tx, in.Tenant); err != nil {
				return err
			}
			if err = o.requireDecidedInvitationTx(ctx, tx, in.Tenant, in.Subject, in.Role); err != nil {
				return err
			}
		}
		seq, source, err := o.store.InvitationIssuerTx(ctx, tx, in.Tenant, issuer)
		if err != nil {
			return err
		}
		if err = o.store.RequirePasskeySessionTx(ctx, tx, in.Tenant, in.Issuer, in.SessionHash, in.FreshUntil); err != nil {
			return err
		}
		if in.SessionRegistrationID != "" {
			active, err := o.store.LocalPasskeyRegistrationActiveTx(ctx, tx, in.Tenant, in.Issuer, in.SessionRegistrationID)
			if err != nil {
				return err
			}
			if !active {
				return store.ErrInvitationUnavailable
			}
		}
		if err = o.store.RequireInvitableSubjectTx(ctx, tx, in.Tenant, in.Subject, subject); err != nil {
			return err
		}
		var roleDigest []byte
		if !authz.LocalInvitationRole(in.Role) {
			if _, roleDigest, err = o.store.InvitationRoleTx(ctx, tx, in.Tenant, in.Role); err != nil {
				return err
			}
		}
		saved, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		now, err := o.store.TenantDatabaseTimeTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		var grant projections.OwnRoleInvitationIssued
		if found {
			if saved.Type != projections.EventAdministratorInvitationIssued && saved.Type != projections.EventMemberInvitationIssued || saved.TenantID != in.Tenant {
				return store.ErrInvitationUnavailable
			}
			if err = json.Unmarshal(saved.Data, &grant); err != nil {
				return err
			}
			savedRole, err := projections.InvitationRole(saved.Type, saved.SchemaVersion, grant.Role)
			if err != nil || savedRole != in.Role || !crypto.ConstantTimeEqual(grant.RoleDigest, roleDigest) {
				return store.ErrInvitationUnavailable
			}
			if grant.SubjectRef != subject || grant.IssuerRef != issuer || grant.IssuerMemberSequence != seq || grant.IssuerCredentialID != source || grant.PolicyDisableID != policy.LastDisabledID || !bytes.Equal(grant.CommandDigest, digest) {
				return store.ErrInvitationUnavailable
			}
			if err = o.proj.ApplyTx(ctx, tx, saved); err != nil {
				return err
			}
			current, err := o.store.CurrentAdministratorInvitationTx(ctx, tx, in.Tenant, subject)
			if err != nil {
				return err
			}
			if current.ID != grant.ID || current.Role != in.Role || current.AcceptedAt != nil || !now.Before(grant.ExpiresAt) {
				return store.ErrInvitationUnavailable
			}
		} else {
			grant.AdministratorInvitationIssued = projections.AdministratorInvitationIssued{ID: uuid.NewString(), IssuerRef: issuer, SubjectRef: subject, IssuerMemberSequence: seq, IssuerCredentialID: source, PolicyDisableID: policy.LastDisabledID, CommandDigest: digest, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
		}
		code, err := firstrun.AdministratorInvitationCode(in.LinkKey, in.Tenant, issuer, subject, grant.ID)
		if err != nil {
			return err
		}
		defer secret.Wipe(code)
		hash := store.InvitationCodeHash(in.Role, roleDigest, in.Email, crypto.SHA256Sum(code))
		if found {
			if !crypto.ConstantTimeEqual(hash, grant.CodeHash) {
				return store.ErrInvitationUnavailable
			}
		} else {
			grant.CodeHash, grant.Role, grant.RoleDigest = hash, in.Role, roleDigest
			released, err := o.lastReleaseReadsInvitationTx(ctx, tx, in.Tenant, subject, in.Role, roleDigest)
			if err != nil {
				return err
			}
			kind, version, payload := projections.EventMemberInvitationIssued, 1, any(grant)
			if released {
				kind, payload = projections.EventAdministratorInvitationIssued, any(grant.AdministratorInvitationIssued)
				if in.Role != "admin" {
					version, payload = projections.RoleInvitationSchema, grant.MemberInvitationIssued
				}
			}
			if err = o.emitLocalInvitationTx(ctx, tx, in.Tenant, in.Issuer, eventID, kind, version, payload); err != nil {
				return err
			}
		}
		result = AdministratorInvitationLink{ID: grant.ID, Code: bytes.Clone(code), ExpiresAt: grant.ExpiresAt}
		return nil
	})
	if err != nil {
		secret.Wipe(result.Code)
		return AdministratorInvitationLink{}, err
	}
	return result, nil
}

type AcceptAdministratorInvitationInput struct {
	AcceptanceDigest    []byte
	Tenant, Subject, ID string
	// Email is the contact address the link carried, empty when it had none.
	Email string
	Code  []byte
	// The caller seals the verifier for the invitation's exact event ID.
	SealedHash []byte
}

func (o *Orchestrator) AcceptAdministratorInvitation(ctx context.Context, in AcceptAdministratorInvitationInput) error {
	name, valid := auth.NormalizeLocalUsername(in.Subject)
	if _, err := uuid.Parse(in.ID); err != nil || in.Tenant == "" || !valid || name != in.Subject || len(in.Code) != 43 || len(in.SealedHash) == 0 || len(in.AcceptanceDigest) != 32 {
		return store.ErrInvitationUnavailable
	}
	subject := privacy.SubjectRef(in.Tenant, in.Subject)
	return o.withTenantCommand(ctx, in.Tenant, func(ctx context.Context, tx pgx.Tx) error {
		policy, err := o.store.LockLocalSigninPolicyTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		grant, err := o.store.CurrentAdministratorInvitationTx(ctx, tx, in.Tenant, subject)
		if err != nil {
			return err
		}
		if !policy.Enabled || policy.LastDisabledID != grant.PolicyDisableID || grant.ID != in.ID || !crypto.ConstantTimeEqual(store.InvitationCodeHash(grant.Role, grant.RoleDigest, in.Email, crypto.SHA256Sum(in.Code)), grant.CodeHash) {
			return store.ErrInvitationUnavailable
		}
		if err = o.lockInvitationMembers(ctx, tx, in.Tenant, grant.IssuerRef, subject); err != nil {
			return err
		}
		// Accepting gives the role: no redefinition of it comes between the check of the role
		// and the member record.
		if o.authority.TwoPeople {
			if err = o.store.LockWhoMayDecideTx(ctx, tx, in.Tenant); err != nil {
				return err
			}
		}
		provider := strings.HasPrefix(grant.IssuerRef, store.ProviderInvitationIssuer)
		if provider {
			if err = o.requireStillWithoutAdministrator(ctx, tx, in.Tenant, grant); err != nil {
				return err
			}
		} else {
			seq, cred, err := o.store.InvitationIssuerTx(ctx, tx, in.Tenant, grant.IssuerRef)
			if err != nil {
				return err
			}
			if seq != grant.IssuerMemberSequence || cred != grant.IssuerCredentialID {
				return store.ErrInvitationUnavailable
			}
		}
		now, err := o.store.TenantDatabaseTimeTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		if grant.AcceptedAt != nil {
			if crypto.ConstantTimeEqual(in.AcceptanceDigest, grant.AcceptanceDigest) {
				return nil
			}
			return store.ErrInvitationUnavailable
		}
		if now.Before(grant.IssuedAt) || !now.Before(grant.ExpiresAt) {
			return store.ErrInvitationUnavailable
		}
		if err = o.store.RequireInvitableSubjectTx(ctx, tx, in.Tenant, in.Subject, subject); err != nil {
			return err
		}
		saved, found, err := o.log.EventByID(ctx, in.ID)
		if err != nil {
			return err
		}
		if found {
			// The source append can survive a failed SQL commit. Finish that
			// exact decision with the verifier sealed for the original acceptance.
			if saved.TenantID != in.Tenant || saved.Type != projections.EventAdministratorInvitationAccepted && saved.Type != projections.EventMemberInvitationAccepted &&
				saved.Type != projections.EventProviderInvitationAccepted {
				return store.ErrInvitationUnavailable
			}
			var original projections.MemberInvitationAccepted
			if err := json.Unmarshal(saved.Data, &original); err != nil {
				return err
			}
			savedRole, err := projections.InvitationRole(saved.Type, saved.SchemaVersion, original.Role)
			if err != nil || savedRole != grant.Role {
				return store.ErrInvitationUnavailable
			}
			if original.Subject != in.Subject || original.Email != in.Email || !crypto.ConstantTimeEqual(original.AcceptanceDigest, in.AcceptanceDigest) {
				return store.ErrInvitationUnavailable
			}
			return o.proj.ApplyTx(ctx, tx, saved)
		}
		if _, err = o.store.RequireInvitedRoleTx(ctx, tx, in.Tenant, grant); err != nil {
			return err
		}
		accept := projections.MemberInvitationAccepted{Role: grant.Role,
			AdministratorInvitationAccepted: projections.AdministratorInvitationAccepted{Subject: in.Subject, SealedHash: in.SealedHash, AcceptedAt: now, AcceptanceDigest: in.AcceptanceDigest, Email: in.Email}}
		released, err := o.lastReleaseReadsInvitationTx(ctx, tx, in.Tenant, subject, grant.Role, grant.RoleDigest)
		if err != nil {
			return err
		}
		kind, version, payload := projections.EventMemberInvitationAccepted, 1, any(accept)
		switch {
		case provider:
			kind = projections.EventProviderInvitationAccepted
		case released:
			kind, payload = projections.EventAdministratorInvitationAccepted, any(accept.AdministratorInvitationAccepted)
			if grant.Role != "admin" {
				version, payload = projections.RoleInvitationSchema, accept
			}
		}
		return o.emitLocalInvitationTx(ctx, tx, in.Tenant, in.Subject, in.ID, kind, version, payload)
	})
}

// lastReleaseReadsInvitationTx reports an invitation that the last release applies as it is
// meant: a built-in role that it knows, for a name that no account ever held.
func (o *Orchestrator) lastReleaseReadsInvitationTx(ctx context.Context, tx pgx.Tx, tenant, subjectRef, role string, roleDigest []byte) (bool, error) {
	if len(roleDigest) > 0 || !projections.ReleasedInvitationRole(role) {
		return false, nil
	}
	err := o.store.RequireNewInvitationSubjectTx(ctx, tx, tenant, subjectRef)
	if errors.Is(err, store.ErrInvitationUnavailable) {
		return false, nil
	}
	return err == nil, err
}

// Existing administrator links retain their exact wire format.
func (o *Orchestrator) emitLocalInvitationTx(ctx context.Context, tx pgx.Tx, tenant, subject, id, kind string, version int, payload any) error {
	if version == 1 {
		return o.emitLocalAccountEventTx(ctx, tx, tenant, subject, id, kind, payload)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: subject})
	var saved events.Event
	return o.emitPreparedTx(ctx, tx, events.Event{ID: id, TenantID: tenant, Type: kind, SchemaVersion: version, Data: raw}, false, &saved)
}
