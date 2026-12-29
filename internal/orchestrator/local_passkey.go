// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/passkey"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// PasskeyCeremony carries only the public browser response and the already
// resolved browser scope. Verification and the durable claim share a transaction.
type PasskeyCeremony struct {
	TenantID, ChallengeID, PolicyID string
	Scope                           store.PasskeyScope
	Party                           passkey.Party
	Response                        []byte
}

type PasskeyEnrollment struct {
	PasskeyCeremony
	SessionRegistrationID string
	SessionHash           string
	FreshUntil            time.Time
	Seal                  func(context.Context, string, []byte, []byte) ([]byte, error)
}

type PasskeyLogin struct {
	PasskeyCeremony
	// ExpectedSubject is supplied by the verified session during a fresh sign-in.
	ExpectedSubject string
	Open            func(context.Context, string, []byte, []byte) ([]byte, error)
}

type PasskeyIdentity struct {
	Subject, RegistrationID, CredentialRevision string
	Roles                                       []string
}

// The origin is retained inside the authenticated registration. The current
// assertion must independently verify its actual origin and the same RP.
type passkeyVerifier struct {
	Key    passkey.Credential
	Origin string
}

// takePasskeyChallengeTx runs with the command's event-bound context and locks.
func (o *Orchestrator) takePasskeyChallengeTx(ctx context.Context, tx pgx.Tx, in PasskeyCeremony, purpose string) (store.PasskeyChallenge, error) {
	if in.TenantID == "" || in.Party.ID() == "" || in.Party.ID() != in.Scope.RPID || in.Party.Origin() != in.Scope.Origin || in.Scope.Purpose != purpose ||
		len(in.Response) == 0 || len(in.Response) > passkey.MaxResponseSize {
		return store.PasskeyChallenge{}, passkey.ErrVerification
	}
	policy, err := o.store.LockLocalSigninPolicyTx(ctx, tx, in.TenantID)
	if err != nil {
		return store.PasskeyChallenge{}, err
	}
	if !policy.Enabled || policy.LastDisabledID != in.PolicyID {
		return store.PasskeyChallenge{}, store.ErrLocalSigninDisabled
	}
	ch, err := o.store.TakePasskeyChallengeTx(ctx, tx, in.TenantID, in.Scope, in.ChallengeID)
	if err != nil {
		return store.PasskeyChallenge{}, err
	}
	// Publication may have survived an interrupted SQL commit. Its original
	// event will project, but a new assertion needs a fresh challenge.
	if _, found, err := o.log.EventByID(ctx, ch.ID); err != nil {
		return store.PasskeyChallenge{}, err
	} else if found {
		return store.PasskeyChallenge{}, store.ErrPasskeyChallengeUnavailable
	}
	return ch, nil
}

func (o *Orchestrator) passkeyMember(ctx context.Context, tx pgx.Tx, tenant, subject string) ([]string, error) {
	if err := o.store.LockTenantMemberSubjectTx(ctx, tx, tenant, subject); err != nil {
		return nil, err
	}
	if err := o.store.CheckTenantMemberBearerAdmissionTx(ctx, tx, tenant, subject); err != nil {
		return nil, err
	}
	if err := o.store.LockLocalPasskeySubjectTx(ctx, tx, tenant, subject); err != nil {
		return nil, err
	}
	roles, status, source, found, pending, err := o.store.MemberSessionAuthorityWithSourceTx(ctx, tx, tenant, subject)
	if err != nil {
		return nil, err
	}
	if !found || pending || status != "active" || source != "local" {
		return nil, passkey.ErrVerification
	}
	return roles, nil
}

func (o *Orchestrator) RegisterLocalPasskey(ctx context.Context, in PasskeyEnrollment) error {
	if in.Seal == nil || in.SessionHash == "" || in.FreshUntil.IsZero() || in.Scope.Subject == "" {
		return passkey.ErrVerification
	}
	return o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		ch, err := o.takePasskeyChallengeTx(ctx, tx, in.PasskeyCeremony, "register")
		if err != nil {
			return err
		}
		subject := in.Scope.Subject
		if _, err := o.passkeyMember(ctx, tx, in.TenantID, subject); err != nil {
			return err
		}
		if err := o.store.RequirePasskeySessionTx(ctx, tx, in.TenantID, subject, in.SessionHash, in.FreshUntil); err != nil {
			return err
		}
		if in.SessionRegistrationID != "" {
			active, err := o.store.LocalPasskeyRegistrationActiveTx(ctx, tx, in.TenantID, subject, in.SessionRegistrationID)
			if err != nil {
				return err
			}
			if !active {
				return passkey.ErrVerification
			}
		}
		key, err := in.Party.VerifyRegistration(ch.Nonce, in.Response)
		if err != nil {
			return err
		}
		if err := o.store.CheckPasskeyRegistrationTx(ctx, tx, in.TenantID, subject, store.LocalPasskey{RPID: key.RPID, CredentialID: key.ID, UserHandle: ch.UserHandle}); err != nil {
			return err
		}
		aad, err := projections.LocalPasskeyAAD(in.TenantID, subject, key.RPID, ch.ID, key.ID, ch.UserHandle)
		if err != nil {
			return err
		}
		plain, err := json.Marshal(passkeyVerifier{Key: key, Origin: in.Party.Origin()})
		if err != nil {
			return err
		}
		defer secret.Wipe(plain)
		sealed, err := in.Seal(ctx, in.TenantID, plain, aad)
		if err != nil {
			return err
		}
		payload := projections.LocalPasskeyRegistered{Subject: subject, RPID: key.RPID, CredentialID: key.ID, UserHandle: ch.UserHandle, SealedVerifier: sealed, Counter: key.Counter, RegisteredAt: time.Now().UTC()}
		return o.emitLocalAccountEventTx(ctx, tx, in.TenantID, subject, ch.ID, projections.EventLocalWebAuthnRegistered, payload)
	})
}

func (o *Orchestrator) SignInWithLocalPasskey(ctx context.Context, in PasskeyLogin) (PasskeyIdentity, error) {
	if in.Open == nil {
		return PasskeyIdentity{}, passkey.ErrVerification
	}
	id, err := passkey.AssertionID(in.Response)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	var identity PasskeyIdentity
	err = o.withTenantCommand(ctx, in.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		ch, err := o.takePasskeyChallengeTx(ctx, tx, in.PasskeyCeremony, "login")
		if err != nil {
			return err
		}
		subject, _, found, err := o.store.LocalPasskeyForAssertionTx(ctx, tx, in.TenantID, in.Party.ID(), id)
		if err != nil {
			return err
		}
		if !found || (in.ExpectedSubject != "" && in.ExpectedSubject != subject) {
			return passkey.ErrVerification
		}
		roles, err := o.passkeyMember(ctx, tx, in.TenantID, subject)
		if err != nil {
			return err
		}
		current, key, found, err := o.store.LocalPasskeyForAssertionTx(ctx, tx, in.TenantID, in.Party.ID(), id)
		if err != nil {
			return err
		}
		if !found || current != subject {
			return passkey.ErrVerification
		}
		aad, err := projections.LocalPasskeyAAD(in.TenantID, subject, key.RPID, key.SourceEventID, id, key.UserHandle)
		if err != nil {
			return err
		}
		plain, err := in.Open(ctx, in.TenantID, key.SealedVerifier, aad)
		if err != nil {
			return errors.New("passkey verifier could not be authenticated")
		}
		defer secret.Wipe(plain)
		var verifier passkeyVerifier
		if json.Unmarshal(plain, &verifier) != nil || verifier.Key.RPID != key.RPID || !bytes.Equal(verifier.Key.ID, id) {
			return passkey.ErrVerification
		}
		registered, err := passkey.PartyForOrigin(verifier.Origin)
		if err != nil || registered.ID() != key.RPID {
			return passkey.ErrVerification
		}
		assertion, err := in.Party.VerifyAssertion(ch.Nonce, key.UserHandle, verifier.Key, in.Response)
		if err != nil {
			return err
		}
		high, warn := passkey.AdvanceCounter(key.Counter, assertion.Counter)
		now := time.Now().UTC()
		if warn {
			warning := projections.LocalPasskeyCounterWarning{Subject: subject, RegistrationID: key.SourceEventID, Previous: key.Counter, Observed: assertion.Counter, At: now}
			warningID := crypto.UUIDv5OID([]byte("trstctl/passkey-counter-warning/" + in.TenantID + "/" + ch.ID))
			if err := o.emitLocalAccountEventTx(ctx, tx, in.TenantID, subject, warningID, projections.EventLocalWebAuthnCounterWarning, warning); err != nil {
				return err
			}
		}
		used := projections.LocalPasskeyUsed{Subject: subject, RPID: key.RPID, CredentialID: id, RegistrationID: key.SourceEventID, Counter: high, UsedAt: now}
		if err := o.emitLocalAccountEventTx(ctx, tx, in.TenantID, subject, ch.ID, projections.EventLocalWebAuthnUsed, used); err != nil {
			return err
		}
		revision, err := o.store.LocalCredentialRevisionTx(ctx, tx, in.TenantID, privacy.SubjectRef(in.TenantID, subject))
		if err != nil {
			return err
		}
		if revision == "" {
			return passkey.ErrVerification
		}
		identity = PasskeyIdentity{Subject: subject, CredentialRevision: revision, RegistrationID: key.SourceEventID, Roles: roles}
		return nil
	})
	if err != nil {
		return PasskeyIdentity{}, err
	}
	return identity, nil
}

func (o *Orchestrator) emitLocalAccountEventTx(ctx context.Context, tx pgx.Tx, tenant, subject, id, kind string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: subject})
	var saved events.Event
	return o.emitPreparedTx(ctx, tx, events.Event{ID: id, TenantID: tenant, Type: kind, Data: raw}, false, &saved)
}
