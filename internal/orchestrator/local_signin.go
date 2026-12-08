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

// ClaimInstallInput is one claim attempt.
type ClaimInstallInput struct {
	TenantID string
	// Username is the normalized (lower case) member subject.
	Username string
	// Presented is the setup code as the person typed it. The caller wipes it.
	Presented []byte
	// PassphraseHash is the encoded Argon2id hash of the chosen passphrase,
	// computed before the transaction so the lock is held only briefly.
	PassphraseHash string
	// ClaimDigest recognizes this claim's own retry (see projections.InstallClaimed).
	ClaimDigest string
	Now         time.Time
}

// ClaimInstall makes the first administrator, atomically. In one tenant
// transaction under the install's advisory lock it checks that the install is
// unclaimed, verifies the setup secret against the live record (constant-time),
// and appends tenant.member.upserted (role admin), tenant.member.login_source_bound
// (local), auth.local.credential.set and install.claimed, each projected in the
// same transaction. Any failure rolls all of it back and leaves the secret live:
// a failed claim never consumes it.
func (o *Orchestrator) ClaimInstall(ctx context.Context, in ClaimInstallInput) error {
	if in.TenantID == "" || in.Username == "" || in.PassphraseHash == "" || in.ClaimDigest == "" || in.Now.IsZero() {
		return errors.New("orchestrator: a claim needs a tenant, a user name, a credential hash, a digest and a time")
	}
	if auth.ReservedSubject(in.Username) {
		return ErrReservedMemberSubject
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Username})
	return o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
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
		matched, ok := store.CheckSetupSecret(active, hasActive, in.Presented, in.Now)
		if !ok {
			return ErrClaimRefused
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND subject_ref = $2)`,
			in.TenantID, privacy.SubjectRef(in.TenantID, in.Username)).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return ErrClaimUserNameTaken
		}
		steps := []struct {
			eventType string
			version   int
			payload   any
		}{
			{projections.EventTenantMemberUpserted, 1, projections.TenantMemberUpserted{
				Subject: in.Username, DisplayName: in.Username, Roles: []string{"admin"}, Source: "local"}},
			{projections.EventTenantMemberLoginSourceBound, 1, projections.TenantMemberLoginSourceBound{
				Subject: in.Username, Source: "local"}},
			{projections.EventLocalCredentialSet, 1, projections.LocalCredentialSet{
				Subject: in.Username, Hash: in.PassphraseHash, SetAt: in.Now.UTC(),
				Reason: projections.LocalCredentialReasonClaim}},
			{projections.EventInstallClaimed, 1, projections.InstallClaimed{
				SecretID: matched.SecretID, ClaimedBy: in.Username, ClaimedAt: in.Now.UTC(), ClaimDigest: in.ClaimDigest}},
		}
		for _, step := range steps {
			raw, err := json.Marshal(step.payload)
			if err != nil {
				return err
			}
			var recorded events.Event
			if err := o.emitPreparedTx(ctx, tx, events.Event{
				Type: step.eventType, TenantID: in.TenantID, SchemaVersion: step.version, Data: raw,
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
}

// ChangeLocalCredentialInput is one passphrase change.
type ChangeLocalCredentialInput struct {
	TenantID string
	Subject  string
	// Hash is the encoded Argon2id hash of the new passphrase.
	Hash string
	// ChangeDigest recognizes a retry of this change (see projections.LocalCredentialSet).
	ChangeDigest string
	Now          time.Time
}

// SetLocalCredential records a subject's new local credential. It is the only
// writer besides ClaimInstall. The event carries the hash, never the passphrase.
func (o *Orchestrator) SetLocalCredential(ctx context.Context, in ChangeLocalCredentialInput) error {
	if in.TenantID == "" || in.Subject == "" || in.Hash == "" || in.ChangeDigest == "" || in.Now.IsZero() {
		return errors.New("orchestrator: a credential change needs a tenant, a subject, a hash, a digest and a time")
	}
	raw, err := json.Marshal(projections.LocalCredentialSet{
		Subject: in.Subject, Hash: in.Hash, SetAt: in.Now.UTC(),
		Reason: projections.LocalCredentialReasonChange, ChangeDigest: in.ChangeDigest,
	})
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Subject})
	_, err = o.emit(ctx, projections.EventLocalCredentialSet, in.TenantID, raw)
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
