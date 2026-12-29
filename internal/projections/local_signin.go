// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// Local sign-in events: the administrator's passphrase kept in this control
// plane. The credential event carries the Argon2id hash sealed under the tenant's
// key. Schema 3 authenticates the event identity alongside the tenant and subject.
const (
	// EventLocalCredentialSet records that a subject's local credential is this
	// hash from now on: at the first-administrator claim, or at a passphrase change.
	EventLocalCredentialSet = "auth.local.credential.set" // #nosec G101 -- an event type name, not a credential (CWE-798)
	// EventLocalCredentialRemoved records that a subject has no local credential.
	EventLocalCredentialRemoved = "auth.local.credential.removed" // #nosec G101 -- an event type name, not a credential (CWE-798)
	// EventLocalSignInSucceeded records one successful local sign-in. Audit
	// evidence only; no read model.
	EventLocalSignInSucceeded = "auth.local.signin_succeeded"
	// EventLocalSignInFailuresSummary is the hourly summary of failed local
	// sign-ins and claims. A failure is never an event of its own. Audit
	// evidence only; no read model.
	EventLocalSignInFailuresSummary = "auth.local.signin_failures_summary"
	// EventLocalResetIssued records a host-issued passphrase reset link for one
	// account: its hash and expiry, never the secret. EventLocalResetConsumed
	// records that the link was used.
	EventLocalResetIssued   = "auth.local.reset_link.issued"
	EventLocalResetConsumed = "auth.local.reset_link.consumed"
)

// Why a local credential was set.
const (
	LocalCredentialReasonClaim  = "claim"
	LocalCredentialReasonChange = "change"
	LocalCredentialReasonReset  = "reset"
)

// LocalCredentialSetSealedSchemaVersion is the schema of auth.local.credential.set
// that carries the Argon2id hash sealed under the tenant's key. Schema 1 carried
// the hash in clear. Current passphrase changes use schema 3. Installation
// claims and host recoveries use schema 5. Replay accepts the earlier formats.
const LocalCredentialSetSealedSchemaVersion = 2

// LocalCredentialSetEventBoundSchemaVersion authenticates the source event ID
// in addition to the tenant and account. The JSON payload has the same fields.
const LocalCredentialSetEventBoundSchemaVersion = 3

// InstallClaimEventID reserves one durable decision for the entire install.
func InstallClaimEventID(tenant string) string {
	return crypto.UUIDv5OID([]byte("trstctl/first-admin-claim/v1\x00" + tenant))
}

// LocalResetEventID reserves one durable decision for this host-issued link.
func LocalResetEventID(tenant, secretID string) string {
	return crypto.UUIDv5OID([]byte("trstctl/local-reset/v1\x00" + tenant + "\x00" + secretID))
}

// LocalCredentialGrantSchemaVersion commits all authority for a claim or reset
// in one source event. Subsequent membership and link events are audit evidence.
const LocalCredentialGrantSchemaVersion = 5

// LocalCredentialGrant carries the one-use link ID and the full credential
// decision. ClaimDigest recognizes a claim retry. ChangeDigest serves reset.
type LocalCredentialGrant struct {
	Subject      string    `json:"subject"`
	SealedHash   []byte    `json:"sealed_hash"`
	SetAt        time.Time `json:"set_at"`
	Reason       string    `json:"reason"`
	ChangeDigest string    `json:"change_digest"`
	SecretID     string    `json:"secret_id"`
	ClaimDigest  string    `json:"claim_digest"`
}

// LocalCredentialSet is the payload of auth.local.credential.set in schemas 2 and 3.
type LocalCredentialSet struct {
	Subject string `json:"subject"`
	// SealedHash is the encoded Argon2id hash ($argon2id$...) sealed under the
	// tenant's key with the associated data for the source schema.
	SealedHash []byte    `json:"sealed_hash"`
	SetAt      time.Time `json:"set_at"`
	Reason     string    `json:"reason"`
	// ChangeDigest recognizes a retry of the same change: a domain-separated
	// SHA-256 over the Idempotency-Key and the subject. Empty for a claim.
	ChangeDigest string `json:"change_digest"`
}

// localCredentialSetV1 is schema 1 of auth.local.credential.set: the hash in clear.
type localCredentialSetV1 struct {
	Subject      string    `json:"subject"`
	Hash         string    `json:"hash"`
	SetAt        time.Time `json:"set_at"`
	Reason       string    `json:"reason"`
	ChangeDigest string    `json:"change_digest"`
}

// LocalCredentialAAD binds a sealed local credential to its tenant and subject.
func LocalCredentialAAD(tenantID, subject string) []byte {
	return []byte("trstctl/local-credential/v1\x00" + tenantID + "\x00" + subject)
}

// LocalCredentialSealAAD reconstructs the associated data for the exact
// source event when verifying ingress, reopening a verifier, or replaying it.
func LocalCredentialSealAAD(tenantID, subject string, schema int, eventID string) ([]byte, error) {
	if tenantID == "" || subject == "" {
		return nil, errors.New("local credential binding needs a tenant and subject")
	}
	switch schema {
	case LocalCredentialSetSealedSchemaVersion:
		return LocalCredentialAAD(tenantID, subject), nil
	case InvitationCredentialFormat:
		if eventID != "" {
			return []byte("trstctl/invited-administrator/v1\x00" + tenantID + "\x00" + subject + "\x00" + eventID), nil
		}
	case LocalCredentialGrantSchemaVersion:
		if eventID != "" {
			return []byte("trstctl/local-credential/v5\x00" + tenantID + "\x00" + subject + "\x00" + eventID), nil
		}
	case LocalCredentialSetEventBoundSchemaVersion:
		if eventID != "" {
			return []byte("trstctl/local-credential/v3\x00" + tenantID + "\x00" + subject + "\x00" + eventID), nil
		}
	}
	return nil, errors.New("invalid local credential source event or seal format")
}

// LocalCredentialRemoved is the payload of auth.local.credential.removed.
type LocalCredentialRemoved struct {
	Subject   string    `json:"subject"`
	RemovedAt time.Time `json:"removed_at"`
	Reason    string    `json:"reason"`
}

// LocalSignInSucceeded is the payload of auth.local.signin_succeeded.
type LocalSignInSucceeded struct {
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
}

// LocalSignInFailuresSummary is the payload of auth.local.signin_failures_summary.
// Kind is "claim" or "login"; Failures counts the failures since From.
type LocalSignInFailuresSummary struct {
	Kind     string    `json:"kind"`
	Failures int       `json:"failures"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
}

// LocalResetIssued is the payload of auth.local.reset_link.issued.
type LocalResetIssued struct {
	SecretID  string    `json:"secret_id"`
	Subject   string    `json:"subject"`
	Hash      string    `json:"hash"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LocalResetConsumed is the payload of auth.local.reset_link.consumed.
type LocalResetConsumed struct {
	SecretID   string    `json:"secret_id"`
	Subject    string    `json:"subject"`
	ConsumedAt time.Time `json:"consumed_at"`
}

func init() {
	for _, t := range []string{EventAdministratorInvitationIssued, EventAdministratorInvitationAccepted, EventMemberInvitationIssued, EventMemberInvitationAccepted, EventProviderInvitationIssued, EventProviderInvitationAccepted, EventProviderInvitationWithdrawn, EventLocalWebAuthnRegistered, EventLocalWebAuthnUsed, EventLocalWebAuthnCounterWarning, EventLocalResetIssued, EventLocalResetConsumed, EventLocalCredentialSet, EventLocalCredentialRemoved, EventLocalSignInSucceeded, EventLocalSignInFailuresSummary} {
		knownSchemaVersions[t] = map[int]bool{1: true}
	}
	knownSchemaVersions[EventAdministratorInvitationIssued][RoleInvitationSchema] = true
	knownSchemaVersions[EventAdministratorInvitationAccepted][RoleInvitationSchema] = true
	knownSchemaVersions[EventLocalCredentialSet][LocalCredentialSetSealedSchemaVersion] = true
	knownSchemaVersions[EventLocalCredentialSet][LocalCredentialSetEventBoundSchemaVersion] = true
	knownSchemaVersions[EventLocalCredentialSet][LocalCredentialGrantSchemaVersion] = true
}

// applyLocalSignInTx projects the credential events and accepts the audit-only ones.
func (p *Projector) applyLocalSignInTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventLocalCredentialSet:
		schema := schemaVersionOf(e)
		if schema == LocalCredentialGrantSchemaVersion {
			var grant LocalCredentialGrant
			if err := decode(e, &grant); err != nil {
				return true, err
			}
			return true, p.applyLocalCredentialGrantTx(ctx, tx, e, grant)
		}
		if schema == 1 {
			var pl localCredentialSetV1
			if err := decode(e, &pl); err != nil {
				return true, err
			}
			return true, p.applyLocalCredentialAndRecoveryTx(ctx, tx, e, pl.Subject, pl.Reason, store.LocalCredential{SourceSchema: schema, SourceEventID: e.ID, Hash: pl.Hash, ChangeDigest: pl.ChangeDigest, SetAt: pl.SetAt})
		}
		var pl LocalCredentialSet
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.applyLocalCredentialAndRecoveryTx(ctx, tx, e, pl.Subject, pl.Reason, store.LocalCredential{SourceSchema: schema, SourceEventID: e.ID, SealedHash: pl.SealedHash, ChangeDigest: pl.ChangeDigest, SetAt: pl.SetAt})
	case EventLocalCredentialRemoved:
		var pl LocalCredentialRemoved
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		if err := p.store.RevokeLocalPasskeysTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, pl.Subject), e.Sequence); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalCredentialRemovedTx(ctx, tx, e.TenantID, pl.Subject)
	case EventLocalResetIssued:
		var pl LocalResetIssued
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalResetIssuedTx(ctx, tx, e.TenantID, pl.SecretID, pl.Subject, pl.Hash, pl.IssuedAt, pl.ExpiresAt)
	case EventLocalResetConsumed:
		var pl LocalResetConsumed
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalResetConsumedTx(ctx, tx, e.TenantID, pl.SecretID, pl.ConsumedAt)
	case EventLocalSignInSucceeded:
		var pl LocalSignInSucceeded
		return true, decode(e, &pl)
	case EventLocalSignInFailuresSummary:
		var pl LocalSignInFailuresSummary
		return true, decode(e, &pl)
	}
	if handled, err := p.applyAdministratorInvitationTx(ctx, tx, e); handled {
		return true, err
	}
	return p.applyLocalPasskeyTx(ctx, tx, e)
}

// The first grant event is sufficient to reconstruct a working administrator
// or a completed reset even when the writer stopped before the next append.
func (p *Projector) applyLocalCredentialGrantTx(ctx context.Context, tx pgx.Tx, e events.Event, g LocalCredentialGrant) error {
	subject, valid := auth.NormalizeLocalUsername(g.Subject)
	if !valid || subject != g.Subject || g.SecretID == "" || len(g.SealedHash) == 0 || g.SetAt.IsZero() {
		return errors.New("invalid local credential grant")
	}
	if err := p.store.LockInstallClaimTx(ctx, tx, e.TenantID); err != nil {
		return err
	}
	switch g.Reason {
	case LocalCredentialReasonClaim:
		if e.ID != InstallClaimEventID(e.TenantID) || g.ClaimDigest == "" || g.ChangeDigest != "" {
			return errors.New("invalid local installation claim")
		}
		state, digest, exists, err := p.store.InstallClaimStateTx(ctx, tx, e.TenantID)
		if err != nil {
			return err
		}
		if !exists || (state == store.InstallClaimed && digest != g.ClaimDigest) {
			return errors.New("local credential grant does not match the installation claim")
		}
		consumed, err := p.store.LocalGrantLinkConsumedTx(ctx, tx, e.TenantID, g.SecretID, "setup", "", g.SetAt)
		if err != nil || consumed {
			return err
		}
		apply, err := p.store.ShouldApplyTenantMemberEventTx(ctx, tx, e.TenantID, g.Subject, e.Sequence)
		if err != nil {
			return err
		}
		if apply {
			if err := p.store.RequireNewInvitationSubjectTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, g.Subject)); err != nil {
				return err
			}
			member := store.TenantMember{TenantID: e.TenantID, Subject: g.Subject, DisplayName: g.Subject, Source: "local", Roles: []string{"admin"}, CreatedAt: g.SetAt, UpdatedAt: g.SetAt, EventSequence: e.Sequence}
			if err := p.store.ApplyTenantMemberUpsertedTx(ctx, tx, member); err != nil {
				return err
			}
			if err := p.store.BindTenantMemberLoginSourceTx(ctx, tx, e.TenantID, g.Subject, "local", ""); err != nil {
				return err
			}
		}
		if err := p.store.ApplyInstallClaimedTx(ctx, tx, e.TenantID, g.SecretID, g.Subject, g.ClaimDigest, g.SetAt); err != nil {
			return err
		}
	case LocalCredentialReasonReset:
		if e.ID != LocalResetEventID(e.TenantID, g.SecretID) || g.ChangeDigest == "" || g.ClaimDigest != "" {
			return errors.New("invalid local recovery grant")
		}
		consumed, err := p.store.LocalGrantLinkConsumedTx(ctx, tx, e.TenantID, g.SecretID, "reset", privacy.SubjectRef(e.TenantID, g.Subject), g.SetAt)
		if err != nil || consumed {
			return err
		}
		if err := p.store.ApplyLocalResetConsumedTx(ctx, tx, e.TenantID, g.SecretID, g.SetAt); err != nil {
			return err
		}
	default:
		return errors.New("unknown local credential grant purpose")
	}
	return p.applyLocalCredentialAndRecoveryTx(ctx, tx, e, g.Subject, g.Reason, store.LocalCredential{SourceSchema: LocalCredentialGrantSchemaVersion, SourceEventID: e.ID, SealedHash: g.SealedHash, SetAt: g.SetAt, ChangeDigest: g.ChangeDigest})
}

func (p *Projector) applyLocalCredentialAndRecoveryTx(ctx context.Context, tx pgx.Tx, e events.Event, subject, reason string, c store.LocalCredential) error {
	if err := p.store.ApplyLocalCredentialSetTx(ctx, tx, e.TenantID, subject, c); err != nil {
		return err
	}
	if reason == LocalCredentialReasonReset {
		if err := p.store.RevokeLocalPasskeysTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, subject), e.Sequence); err != nil {
			return err
		}
	}
	if reason == LocalCredentialReasonReset || reason == LocalCredentialReasonChange {
		return p.store.FinishLocalCredentialRecoveryTx(ctx, tx, e.TenantID, privacy.SubjectRef(e.TenantID, subject), c.Revision(), reason == LocalCredentialReasonReset, c.SetAt)
	}
	return nil
}

// localSignInPrivacyPolicies classifies every field. The subject is a user name,
// which is personal data (exact, like a member's subject); the hash is opaque,
// like a token hash.
func localSignInPrivacyPolicies() map[string]events.PrivacyEventPolicy {
	return localSignInPrivacyPoliciesFor(1)
}

func localSignInPrivacyPoliciesFor(version int) map[string]events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
	)
	credField := "/hash"
	if version >= LocalCredentialSetSealedSchemaVersion {
		credField = "/sealed_hash"
	}
	return map[string]events.PrivacyEventPolicy{
		EventAdministratorInvitationIssued: privacyRules(
			privacyRule("/id", opaque), privacyRule("/issuer_ref", opaque), privacyRule("/subject_ref", opaque),
			privacyRule("/issuer_member_sequence", opaque), privacyRule("/issuer_credential_id", opaque), privacyRule("/policy_disable_id", opaque),
			privacyRule("/command_digest", opaque), privacyRule("/code_hash", opaque), privacyRule("/issued_at", opaque), privacyRule("/expires_at", opaque)),
		EventAdministratorInvitationAccepted: privacyRules(privacyRule("/subject", exact), privacyRule("/sealed_hash", opaque), privacyRule("/acceptance_digest", opaque), privacyRule("/accepted_at", opaque), privacyRule("/email", exact)),
		EventLocalWebAuthnRegistered: privacyRules(
			privacyRule("/subject", exact), privacyRule("/rp_id", opaque), privacyRule("/credential_id", opaque), privacyRule("/user_handle", opaque),
			privacyRule("/sealed_verifier", opaque), privacyRule("/counter", opaque), privacyRule("/registered_at", opaque)),
		EventLocalWebAuthnUsed: privacyRules(
			privacyRule("/subject", exact), privacyRule("/rp_id", opaque), privacyRule("/credential_id", opaque),
			privacyRule("/registration_id", opaque), privacyRule("/counter", opaque), privacyRule("/used_at", opaque)),
		EventLocalWebAuthnCounterWarning: privacyRules(
			privacyRule("/subject", exact), privacyRule("/registration_id", opaque), privacyRule("/previous", opaque), privacyRule("/observed", opaque), privacyRule("/at", opaque)),
		EventLocalCredentialSet: privacyRules(
			privacyRule("/subject", exact), privacyRule(credField, opaque), privacyRule("/set_at", opaque),
			privacyRule("/reason", opaque), privacyRule("/change_digest", opaque)),
		EventLocalResetIssued: privacyRules(
			privacyRule("/secret_id", opaque), privacyRule("/subject", exact), privacyRule("/hash", opaque),
			privacyRule("/issued_at", opaque), privacyRule("/expires_at", opaque)),
		EventLocalResetConsumed: privacyRules(
			privacyRule("/secret_id", opaque), privacyRule("/subject", exact), privacyRule("/consumed_at", opaque)),
		EventLocalCredentialRemoved: privacyRules(
			privacyRule("/subject", exact), privacyRule("/removed_at", opaque), privacyRule("/reason", opaque)),
		EventLocalSignInSucceeded: privacyRules(
			privacyRule("/subject", exact), privacyRule("/at", opaque)),
		EventLocalSignInFailuresSummary: privacyRules(
			privacyRule("/kind", opaque), privacyRule("/failures", opaque),
			privacyRule("/from", opaque), privacyRule("/to", opaque)),
	}
}

func addLocalSignInPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	for t, p := range localSignInPrivacyPolicies() {
		policies[privacyEventPolicyKey{t, 1}] = p
	}
	for t, p := range ssoSignInPrivacyPolicies() {
		policies[privacyEventPolicyKey{t, 1}] = p
	}
	for t, p := range signInCheckPrivacyPolicies() {
		policies[privacyEventPolicyKey{t, 1}] = p
	}
	for t, p := range restoreNoticePrivacyPolicies() {
		policies[privacyEventPolicyKey{t, 1}] = p
	}
	for _, v := range []int{LocalCredentialSetSealedSchemaVersion, LocalCredentialSetEventBoundSchemaVersion} {
		policies[privacyEventPolicyKey{EventLocalCredentialSet, v}] = localSignInPrivacyPoliciesFor(v)[EventLocalCredentialSet]
	}
	for kind, member := range map[string]string{EventAdministratorInvitationIssued: EventMemberInvitationIssued,
		EventAdministratorInvitationAccepted: EventMemberInvitationAccepted} {
		fields := append([]events.PrivacyFieldRule{}, policies[privacyEventPolicyKey{kind, 1}].Rules...)
		fields = append(fields, privacyRule("/role", events.PrivacyFieldOpaqueExact))
		policies[privacyEventPolicyKey{kind, RoleInvitationSchema}] = privacyRules(slices.Clone(fields)...)
		if member == EventMemberInvitationIssued {
			fields = append(fields, privacyRule("/role_digest", events.PrivacyFieldOpaqueExact))
		}
		policies[privacyEventPolicyKey{member, 1}] = privacyRules(fields...)
	}
	operator := privacyRule("/operator", events.PrivacyFieldIdentityExact)
	for provider, kind := range map[string]string{EventProviderInvitationIssued: EventAdministratorInvitationIssued,
		EventProviderInvitationAccepted: EventMemberInvitationAccepted} {
		fields := append([]events.PrivacyFieldRule{}, policies[privacyEventPolicyKey{kind, 1}].Rules...)
		if provider == EventProviderInvitationIssued {
			fields = append(fields, operator)
		}
		policies[privacyEventPolicyKey{provider, 1}] = privacyRules(fields...)
	}
	policies[privacyEventPolicyKey{EventProviderInvitationWithdrawn, 1}] = privacyRules(
		privacyRule("/id", events.PrivacyFieldOpaqueExact), operator, privacyRule("/at", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventLocalCredentialSet, LocalCredentialGrantSchemaVersion}] = privacyRules(
		privacyRule("/subject", events.PrivacyFieldIdentityExact), privacyRule("/sealed_hash", events.PrivacyFieldOpaqueExact),
		privacyRule("/set_at", events.PrivacyFieldOpaqueExact), privacyRule("/reason", events.PrivacyFieldOpaqueExact),
		privacyRule("/change_digest", events.PrivacyFieldOpaqueExact), privacyRule("/secret_id", events.PrivacyFieldOpaqueExact), privacyRule("/claim_digest", events.PrivacyFieldOpaqueExact))
}

func addLocalSignInPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventProviderInvitationIssued, 1}] = privacyPayloadShape[ProviderInvitationIssued]()
	shapes[privacyEventPolicyKey{EventProviderInvitationAccepted, 1}] = privacyPayloadShape[MemberInvitationAccepted]()
	shapes[privacyEventPolicyKey{EventProviderInvitationWithdrawn, 1}] = privacyPayloadShape[ProviderInvitationWithdrawn]()
	shapes[privacyEventPolicyKey{EventAdministratorInvitationIssued, RoleInvitationSchema}] = privacyPayloadShape[MemberInvitationIssued]()
	shapes[privacyEventPolicyKey{EventAdministratorInvitationAccepted, RoleInvitationSchema}] = privacyPayloadShape[MemberInvitationAccepted]()
	shapes[privacyEventPolicyKey{EventMemberInvitationIssued, 1}] = privacyPayloadShape[OwnRoleInvitationIssued]()
	shapes[privacyEventPolicyKey{EventMemberInvitationAccepted, 1}] = privacyPayloadShape[MemberInvitationAccepted]()
	shapes[privacyEventPolicyKey{EventAdministratorInvitationIssued, 1}] = privacyPayloadShape[AdministratorInvitationIssued]()
	shapes[privacyEventPolicyKey{EventAdministratorInvitationAccepted, 1}] = privacyPayloadShape[AdministratorInvitationAccepted]()
	shapes[privacyEventPolicyKey{EventLocalWebAuthnRegistered, 1}] = privacyPayloadShape[LocalPasskeyRegistered]()
	shapes[privacyEventPolicyKey{EventLocalWebAuthnUsed, 1}] = privacyPayloadShape[LocalPasskeyUsed]()
	shapes[privacyEventPolicyKey{EventLocalWebAuthnCounterWarning, 1}] = privacyPayloadShape[LocalPasskeyCounterWarning]()
	shapes[privacyEventPolicyKey{EventLocalCredentialSet, 1}] = privacyPayloadShape[localCredentialSetV1]()
	for _, v := range []int{LocalCredentialSetSealedSchemaVersion, LocalCredentialSetEventBoundSchemaVersion} {
		shapes[privacyEventPolicyKey{EventLocalCredentialSet, v}] = privacyPayloadShape[LocalCredentialSet]()
	}
	shapes[privacyEventPolicyKey{EventLocalCredentialSet, LocalCredentialGrantSchemaVersion}] = privacyPayloadShape[LocalCredentialGrant]()
	shapes[privacyEventPolicyKey{EventLocalResetIssued, 1}] = privacyPayloadShape[LocalResetIssued]()
	shapes[privacyEventPolicyKey{EventLocalResetConsumed, 1}] = privacyPayloadShape[LocalResetConsumed]()
	shapes[privacyEventPolicyKey{EventLocalCredentialRemoved, 1}] = privacyPayloadShape[LocalCredentialRemoved]()
	shapes[privacyEventPolicyKey{EventLocalSignInSucceeded, 1}] = privacyPayloadShape[LocalSignInSucceeded]()
	shapes[privacyEventPolicyKey{EventLocalSignInFailuresSummary, 1}] = privacyPayloadShape[LocalSignInFailuresSummary]()
	shapes[privacyEventPolicyKey{EventSSOSignInSucceeded, 1}] = privacyPayloadShape[SSOSignInSucceeded]()
	shapes[privacyEventPolicyKey{EventSSOSessionsEnded, 1}] = privacyPayloadShape[SSOSessionsEnded]()
	shapes[privacyEventPolicyKey{EventSignInChecksSet, 1}] = privacyPayloadShape[SignInChecksSet]()
	shapes[privacyEventPolicyKey{EventSSOProviderRefused, 1}] = privacyPayloadShape[SSOProviderRefused]()
	shapes[privacyEventPolicyKey{EventSSORolesChanged, 1}] = privacyPayloadShape[SSORolesChanged]()
	shapes[privacyEventPolicyKey{EventRestoreNoticeAcknowledged, 1}] = privacyPayloadShape[RestoreNoticeAcknowledged]()
	shapes[privacyEventPolicyKey{EventRestoreCompleted, 1}] = privacyPayloadShape[RestoreCompleted]()
}
