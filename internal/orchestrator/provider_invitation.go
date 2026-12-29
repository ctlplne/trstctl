// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ProviderInvitationLifetime is how long a provider's link for a first administrator works.
const ProviderInvitationLifetime = 72 * time.Hour

// ProviderInvitationInput is one provider's request for the link of a customer's first
// administrator. Operator names the person at the provider as the customer will read it.
type ProviderInvitationInput struct {
	Tenant, Operator, Subject, IdempotencyKey string
	LinkKey                                   []byte
}

// providerIssuerRef is the issuer reference of a provider's link.
func providerIssuerRef(tenant, operator string) string {
	return store.ProviderInvitationIssuer + privacy.SubjectRef(tenant, operator)
}

// providerIssuerCredential stands where a member's link names the passphrase of its issuer:
// a provider's link rests on the tenant having no administrator instead.
const providerIssuerCredential = "provider"

// IssueProviderAdministratorInvitation is the second kind of issuer of the one invitation
// mechanism: a provider, for a tenant that never had an administrator. The caller has checked
// that the operator may set this customer up. The tenant's history records who made the link.
func (o *Orchestrator) IssueProviderAdministratorInvitation(ctx context.Context, in ProviderInvitationInput) (AdministratorInvitationLink, error) {
	var result AdministratorInvitationLink
	name, valid := auth.NormalizeLocalUsername(in.Subject)
	if in.Tenant == "" || strings.TrimSpace(in.Operator) == "" || !valid || name != in.Subject ||
		in.IdempotencyKey == "" || len(in.IdempotencyKey) > 200 || len(in.LinkKey) < 32 {
		return result, store.ErrInvitationUnavailable
	}
	issuer, subject := providerIssuerRef(in.Tenant, in.Operator), privacy.SubjectRef(in.Tenant, in.Subject)
	digest := crypto.SHA256Sum([]byte("trstctl/provider-invite/v1\x00" + in.Tenant + "\x00" + issuer + "\x00" + in.IdempotencyKey))
	eventID := "provider-invite-" + hex.EncodeToString(digest)
	err := o.withTenantCommand(ctx, in.Tenant, func(ctx context.Context, tx pgx.Tx) error {
		policy, err := o.store.LockLocalSigninPolicyTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		if !policy.Enabled {
			return store.ErrLocalSigninDisabled
		}
		if err = o.lockInvitationMembers(ctx, tx, in.Tenant, issuer, subject); err != nil {
			return err
		}
		had, err := o.store.TenantHadAdministratorTx(ctx, tx, in.Tenant)
		if err != nil {
			return err
		}
		if had {
			return store.ErrTenantHasAdministrator
		}
		if err = o.store.RequireInvitableSubjectTx(ctx, tx, in.Tenant, in.Subject, subject); err != nil {
			return err
		}
		saved, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		var grant projections.ProviderInvitationIssued
		if found {
			if saved.Type != projections.EventProviderInvitationIssued || saved.TenantID != in.Tenant {
				return store.ErrInvitationUnavailable
			}
			if err = json.Unmarshal(saved.Data, &grant); err != nil {
				return err
			}
			if grant.SubjectRef != subject || grant.IssuerRef != issuer || !bytes.Equal(grant.CommandDigest, digest) {
				return store.ErrInvitationUnavailable
			}
		} else {
			now, err := o.store.TenantDatabaseTimeTx(ctx, tx, in.Tenant)
			if err != nil {
				return err
			}
			grant.AdministratorInvitationIssued = projections.AdministratorInvitationIssued{ID: uuid.NewString(), IssuerRef: issuer,
				SubjectRef: subject, IssuerMemberSequence: 1, IssuerCredentialID: providerIssuerCredential,
				PolicyDisableID: policy.LastDisabledID, CommandDigest: digest, IssuedAt: now, ExpiresAt: now.Add(ProviderInvitationLifetime)}
			grant.Operator = in.Operator
		}
		code, err := firstrun.AdministratorInvitationCode(in.LinkKey, in.Tenant, issuer, subject, grant.ID)
		if err != nil {
			return err
		}
		defer secret.Wipe(code)
		hash := store.InvitationCodeHash("admin", nil, "", crypto.SHA256Sum(code))
		if found {
			if !crypto.ConstantTimeEqual(hash, grant.CodeHash) {
				return store.ErrInvitationUnavailable
			}
			if err = o.proj.ApplyTx(ctx, tx, saved); err != nil {
				return err
			}
		} else {
			grant.CodeHash = hash
			if err = o.emitProviderInvitationTx(ctx, tx, in.Tenant, in.Operator, eventID, projections.EventProviderInvitationIssued, grant); err != nil {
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

// WithdrawProviderAdministratorInvitation ends the unused link of a provider.
func (o *Orchestrator) WithdrawProviderAdministratorInvitation(ctx context.Context, tenant, operator, id, idempotencyKey string) error {
	if _, err := uuid.Parse(id); err != nil || tenant == "" || operator == "" || idempotencyKey == "" {
		return store.ErrInvitationUnavailable
	}
	eventID := "provider-withdraw-" + hex.EncodeToString(crypto.SHA256Sum([]byte("trstctl/provider-withdraw/v1\x00"+tenant+"\x00"+id+"\x00"+idempotencyKey)))
	return o.withTenantCommand(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
		saved, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if found {
			return o.proj.ApplyTx(ctx, tx, saved)
		}
		now, err := o.store.TenantDatabaseTimeTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		return o.emitProviderInvitationTx(ctx, tx, tenant, operator, eventID, projections.EventProviderInvitationWithdrawn,
			projections.ProviderInvitationWithdrawn{ID: id, Operator: operator, At: now})
	})
}

// requireStillWithoutAdministrator ends a provider's link as soon as the tenant's own people
// hold it by any other way.
func (o *Orchestrator) requireStillWithoutAdministrator(ctx context.Context, tx pgx.Tx, tenant string, grant store.AdministratorInvitation) error {
	if grant.AcceptedAt != nil {
		return nil // a repeat of the acceptance that already succeeded
	}
	had, err := o.store.TenantHadAdministratorTx(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if had {
		return store.ErrInvitationUnavailable
	}
	return nil
}

func (o *Orchestrator) emitProviderInvitationTx(ctx context.Context, tx pgx.Tx, tenant, operator, id, kind string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: "provider:" + operator})
	var saved events.Event
	return o.emitPreparedTx(ctx, tx, events.Event{ID: id, TenantID: tenant, Type: kind, Data: raw}, false, &saved)
}
