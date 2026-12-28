// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ErrClaimRefused is every way a setup code can fail to claim the install:
// wrong, malformed, expired, consumed, superseded, or no install waiting. The
// caller answers all of them identically.
var ErrClaimRefused = errors.New("orchestrator: the setup code was not accepted")

// ErrInstallAlreadyClaimed means the install was claimed before this attempt.
var ErrInstallAlreadyClaimed = errors.New("orchestrator: this install is already set up")

// ErrClaimUserNameTaken means a member record already uses the requested user name.
var ErrClaimUserNameTaken = errors.New("orchestrator: that user name is already in use")

// PreparedLocalCredential holds a verifier sealed for one specific credential
// event. The event ID is allocated before sealing and reused for the append.
type PreparedLocalCredential struct {
	EventID    string
	SealedHash []byte
}

// applySavedCredentialGrantTx handles a JetStream acknowledgment followed by
// a lost SQL commit. Restore the exact original decision, including its sealed
// verifier. A retry never replaces those bytes with a newly computed hash.
func (o *Orchestrator) applySavedCredentialGrantTx(ctx context.Context, tx pgx.Tx, tenant, id, purpose string) (projections.LocalCredentialGrant, bool, error) {
	var g projections.LocalCredentialGrant
	e, found, err := o.log.EventByID(ctx, id)
	if err != nil || !found {
		return g, false, err
	}
	if e.TenantID != tenant || e.Type != projections.EventLocalCredentialSet || e.SchemaVersion != projections.LocalCredentialGrantSchemaVersion {
		return g, false, ErrClaimRefused
	}
	if err := json.Unmarshal(e.Data, &g); err != nil {
		return g, false, err
	}
	if g.Reason != purpose {
		return g, false, ErrClaimRefused
	}
	return g, true, o.proj.ApplyTx(ctx, tx, e)
}

func (o *Orchestrator) emitCredentialGrantTx(ctx context.Context, tx pgx.Tx, tenant, id string, g projections.LocalCredentialGrant) error {
	payload, err := json.Marshal(g)
	if err != nil {
		return err
	}
	var saved events.Event
	return o.emitPreparedTx(ctx, tx, events.Event{ID: id, Type: projections.EventLocalCredentialSet, TenantID: tenant, SchemaVersion: projections.LocalCredentialGrantSchemaVersion, Data: payload}, false, &saved)
}

// ClaimInstallInput is one claim attempt.
type ClaimInstallInput struct {
	TenantID string
	// Username is the normalized (lower case) member subject.
	Username string
	// Email is where notices that name the person go, or nothing.
	Email string
	// Presented is the setup code as the person typed it. The caller wipes it.
	Presented []byte
	// Credential holds the encoded Argon2id hash of the chosen passphrase, sealed
	// under the tenant's key (projections.LocalCredentialSealAAD), computed before
	// the transaction so the lock is held only briefly.
	Credential PreparedLocalCredential
	// ClaimDigest recognizes this claim's own retry (see projections.InstallClaimed).
	ClaimDigest string
	Now         func() time.Time
}

// ClaimInstall makes the first administrator, atomically. In one tenant
// transaction under the install's advisory lock it checks that the install is
// unclaimed, verifies the setup secret against the live record (constant-time),
// and publishes the complete authority in the first event. A retry after an
// interrupted SQL commit projects that original decision. The following events
// preserve the install and membership audit trail for existing consumers.
func (o *Orchestrator) ClaimInstall(ctx context.Context, in ClaimInstallInput) error {
	if in.TenantID == "" || in.Username == "" || (in.Credential.EventID == "" || len(in.Credential.SealedHash) == 0) || in.ClaimDigest == "" || in.Now == nil {
		return errors.New("orchestrator: a claim needs a tenant, a user name, a credential hash, a digest and a time")
	}
	if auth.ReservedSubject(in.Username) {
		return ErrReservedMemberSubject
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Username})
	var recovered bool
	err := o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockInstallClaimTx(ctx, tx, in.TenantID); err != nil {
			return err
		}
		state, _, found, err := o.store.InstallClaimStateTx(ctx, tx, in.TenantID)
		if err != nil {
			return err
		}
		if found && state == store.InstallClaimed {
			return ErrInstallAlreadyClaimed
		}
		if !found {
			return ErrClaimRefused
		}
		active, hasActive, err := o.store.ActiveSetupSecretTx(ctx, tx, in.TenantID)
		if err != nil {
			return err
		}
		now := in.Now().UTC()
		matched, ok := store.CheckSetupSecret(active, hasActive, in.Presented, now)
		if !ok {
			return ErrClaimRefused
		}
		id := projections.InstallClaimEventID(in.TenantID)
		if in.Credential.EventID != id {
			return ErrClaimRefused
		}
		_, found, err = o.applySavedCredentialGrantTx(ctx, tx, in.TenantID, id, projections.LocalCredentialReasonClaim)
		if err != nil {
			return err
		}
		if found {
			recovered = true
			return nil
		}
		if err := o.store.LockTenantMemberSubjectTx(ctx, tx, in.TenantID, in.Username); err != nil {
			return err
		}
		if err := o.store.RequireNewInvitationSubjectTx(ctx, tx, in.TenantID, privacy.SubjectRef(in.TenantID, in.Username)); err != nil {
			if errors.Is(err, store.ErrInvitationUnavailable) {
				return ErrClaimUserNameTaken
			}
			return err
		}
		grant := projections.LocalCredentialGrant{Subject: in.Username, Reason: projections.LocalCredentialReasonClaim, SetAt: now, SealedHash: in.Credential.SealedHash, SecretID: matched.SecretID, ClaimDigest: in.ClaimDigest}
		if err := o.emitCredentialGrantTx(ctx, tx, in.TenantID, id, grant); err != nil {
			return err
		}
		steps := []struct {
			eventType string
			payload   any
		}{
			{projections.EventTenantMemberUpserted, projections.TenantMemberUpserted{
				Subject: in.Username, DisplayName: in.Username, Email: in.Email, Roles: []string{"admin"}, Source: "local"}},
			{projections.EventTenantMemberLoginSourceBound, projections.TenantMemberLoginSourceBound{
				Subject: in.Username, Source: "local"}},
			{projections.EventInstallClaimed, projections.InstallClaimed{
				SecretID: matched.SecretID, ClaimedBy: in.Username, ClaimedAt: now, ClaimDigest: in.ClaimDigest}},
		}
		for _, step := range steps {
			raw, err := json.Marshal(step.payload)
			if err != nil {
				return err
			}
			var recorded events.Event
			if err := o.emitPreparedTx(ctx, tx, events.Event{
				Type: step.eventType, TenantID: in.TenantID, SchemaVersion: events.DefaultSchemaVersion, Data: raw,
			}, false, &recorded); err != nil {
				return err
			}
		}
		// The member must now be bound to the local source; anything else means
		// the record was taken by another source in this tenant and the claim
		// must not stand.
		var bound *string
		if err := tx.QueryRow(ctx, `SELECT login_source FROM tenant_members WHERE tenant_id = $1 AND subject = $2`,
			in.TenantID, in.Username).Scan(&bound); err != nil {
			return err
		}
		if bound == nil || *bound != "local" {
			return errors.New("orchestrator: the claim could not bind the administrator to local sign-in")
		}
		return nil
	})
	if err == nil && recovered {
		return ErrInstallAlreadyClaimed
	}
	return err
}

// ChangeLocalCredentialInput is one passphrase change.
type ChangeLocalCredentialInput struct {
	// The session and verifier that authorized this replacement.
	SessionHash, PolicyID, RegistrationID string
	FreshUntil                            time.Time
	ExpectedRevision                      string
	TenantID                              string
	Subject                               string
	// Credential holds the encoded Argon2id hash of the new passphrase, sealed under
	// the tenant's key (projections.LocalCredentialSealAAD).
	Credential PreparedLocalCredential
	// ChangeDigest recognizes a retry of this change (see projections.LocalCredentialSet).
	ChangeDigest string
	Now          time.Time
}

// SetLocalCredential records a subject's new local credential. It is the only
// writer besides ClaimInstall. The event carries the sealed hash, never the passphrase.
func (o *Orchestrator) SetLocalCredential(ctx context.Context, in ChangeLocalCredentialInput) error {
	if in.ExpectedRevision == "" || in.SessionHash == "" || in.FreshUntil.IsZero() || in.TenantID == "" || in.Subject == "" || (in.Credential.EventID == "" || len(in.Credential.SealedHash) == 0) || in.ChangeDigest == "" || in.Now.IsZero() {
		return errors.New("orchestrator: a credential change needs a tenant, a subject, a sealed hash, a digest and a time")
	}
	raw, err := json.Marshal(projections.LocalCredentialSet{
		Subject: in.Subject, SealedHash: in.Credential.SealedHash, SetAt: in.Now.UTC(),
		Reason: projections.LocalCredentialReasonChange, ChangeDigest: in.ChangeDigest,
	})
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Subject})
	return o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		policy, err := o.store.LockLocalSigninPolicyTx(ctx, tx, in.TenantID)
		if err != nil {
			return err
		}
		if !policy.Enabled || policy.LastDisabledID != in.PolicyID {
			return store.ErrLocalCredentialChanged
		}
		if err := o.store.LockInstallClaimTx(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if _, err := o.passkeyMember(ctx, tx, in.TenantID, in.Subject); err != nil {
			return err
		}
		current, err := o.store.LocalCredentialRevisionTx(ctx, tx, in.TenantID, privacy.SubjectRef(in.TenantID, in.Subject))
		if err != nil {
			return err
		}
		if err := o.store.RequirePasskeySessionTx(ctx, tx, in.TenantID, in.Subject, in.SessionHash, in.FreshUntil); err != nil {
			return err
		}
		if in.RegistrationID != "" {
			active, err := o.store.LocalPasskeyRegistrationActiveTx(ctx, tx, in.TenantID, in.Subject, in.RegistrationID)
			if err != nil {
				return err
			}
			if !active {
				return store.ErrLocalCredentialChanged
			}
		}
		if current != in.ExpectedRevision {
			return store.ErrLocalCredentialChanged
		}
		var recorded events.Event
		return o.emitPreparedTx(ctx, tx, events.Event{ID: in.Credential.EventID, Type: projections.EventLocalCredentialSet, TenantID: in.TenantID, SchemaVersion: projections.LocalCredentialSetEventBoundSchemaVersion, Data: raw}, false, &recorded)
	})
}

// IssueLocalReset records a host-issued passphrase reset secret for one
// account: only the secret's hash and expiry. The actor is the local recovery
// system actor, which is the audit evidence that someone with custody of the
// host issued it.
func (o *Orchestrator) IssueLocalReset(ctx context.Context, tenantID, subject, secretID, hash string, issuedAt, expiresAt time.Time) error {
	if tenantID == "" || subject == "" || secretID == "" || hash == "" || issuedAt.IsZero() || expiresAt.IsZero() {
		return errors.New("orchestrator: a reset link needs a tenant, a subject, an id, a hash and times")
	}
	raw, err := json.Marshal(projections.LocalResetIssued{
		SecretID: secretID, Subject: subject, Hash: hash, IssuedAt: issuedAt.UTC(), ExpiresAt: expiresAt.UTC(),
	})
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: eventspec.LocalRecoveryActor})
	_, err = o.emit(ctx, projections.EventLocalResetIssued, tenantID, raw)
	return err
}

// ConsumeLocalResetInput is one use of a reset link.
type ConsumeLocalResetInput struct {
	TenantID string
	// Username is the normalized member subject the link was issued for.
	Username string
	// Presented is the reset code as typed. The caller wipes it.
	Presented []byte
	// Credential holds the new passphrase's Argon2id hash sealed under the tenant's key.
	Credential PreparedLocalCredential
	// ChangeDigest recognizes this credential in the read model.
	ChangeDigest string
	Now          func() time.Time
}

// ConsumeLocalReset sets a new passphrase with a reset link, atomically: in one
// tenant transaction under the install's advisory lock it checks that the live
// reset secret is this account's, unexpired and matches the presented code,
// then publishes one credential grant which consumes the link and installs the
// replacement. A later event preserves the link-consumption audit trail.
func (o *Orchestrator) ConsumeLocalReset(ctx context.Context, in ConsumeLocalResetInput) error {
	if in.TenantID == "" || in.Username == "" || (in.Credential.EventID == "" || len(in.Credential.SealedHash) == 0) || in.ChangeDigest == "" || in.Now == nil {
		return errors.New("orchestrator: a reset needs a tenant, a user name, a sealed hash, a digest and a time")
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Username})
	var refused bool
	err := o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockInstallClaimTx(ctx, tx, in.TenantID); err != nil {
			return err
		}
		active, found, err := o.store.ActiveLocalResetSecretTx(ctx, tx, in.TenantID)
		if err != nil {
			return err
		}
		now := in.Now().UTC()
		matched, ok := store.CheckSetupSecret(active.SetupSecret, found, in.Presented, now)
		if !ok || active.SubjectRef != privacy.SubjectRef(in.TenantID, in.Username) {
			return ErrClaimRefused
		}
		id := projections.LocalResetEventID(in.TenantID, matched.SecretID)
		if in.Credential.EventID != id {
			return ErrClaimRefused
		}
		original, found, err := o.applySavedCredentialGrantTx(ctx, tx, in.TenantID, id, projections.LocalCredentialReasonReset)
		if err != nil {
			return err
		}
		if found {
			refused = original.Subject != in.Username || original.SecretID != matched.SecretID || original.ChangeDigest != in.ChangeDigest
			return nil
		}
		grant := projections.LocalCredentialGrant{Subject: in.Username, Reason: projections.LocalCredentialReasonReset, SetAt: now, SealedHash: in.Credential.SealedHash, SecretID: matched.SecretID, ChangeDigest: in.ChangeDigest}
		if err := o.emitCredentialGrantTx(ctx, tx, in.TenantID, id, grant); err != nil {
			return err
		}
		return o.emitLocalAccountEventTx(ctx, tx, in.TenantID, in.Username, "", projections.EventLocalResetConsumed, projections.LocalResetConsumed{SecretID: matched.SecretID, Subject: in.Username, ConsumedAt: now})
	})
	if err == nil && refused {
		return ErrClaimRefused
	}
	return err
}

// RemoveLocalCredential records that a subject has no local credential.
func (o *Orchestrator) RemoveLocalCredential(ctx context.Context, tenantID, subject, reason string, at time.Time) error {
	if tenantID == "" || subject == "" || reason == "" {
		return errors.New("orchestrator: removing a credential needs a tenant, a subject and a reason")
	}
	raw, err := json.Marshal(projections.LocalCredentialRemoved{Subject: subject, RemovedAt: at.UTC(), Reason: reason})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventLocalCredentialRemoved, tenantID, raw)
	return err
}

// RecordLocalSignIn appends the evidence of one successful local sign-in.
func (o *Orchestrator) RecordLocalSignIn(ctx context.Context, tenantID, subject string, at time.Time) error {
	raw, err := json.Marshal(projections.LocalSignInSucceeded{Subject: subject, At: at.UTC()})
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: subject})
	_, err = o.emit(ctx, projections.EventLocalSignInSucceeded, tenantID, raw)
	return err
}

// RecordLocalSignInFailuresSummary appends the hourly summary of failures.
func (o *Orchestrator) RecordLocalSignInFailuresSummary(ctx context.Context, tenantID, kind string, failures int, from, to time.Time) error {
	raw, err := json.Marshal(projections.LocalSignInFailuresSummary{Kind: kind, Failures: failures, From: from.UTC(), To: to.UTC()})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventLocalSignInFailuresSummary, tenantID, raw)
	return err
}
