// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"time"

	"trstctl.com/trstctl/internal/events"
)

// Install setup events. A fresh install holds one default organization; its
// first administrator claims it with a one-time setup secret. Only the secret's
// salted-by-domain SHA-256 is ever written to an event; the secret itself is
// never in an event, a log or a read model.
const (
	// EventSetupSecretIssued records a new setup secret: its hash, expiry and how
	// it was delivered (terminal, file or pre-seeded).
	EventSetupSecretIssued = "install.setup_secret.issued"
	// EventSetupSecretRevoked records that a secret no longer works (superseded
	// by a newer one on restart).
	EventSetupSecretRevoked = "install.setup_secret.revoked"
	// EventInstallClaimed records that the first administrator claimed the
	// install. After it no setup secret is ever issued again. POST /setup/claim
	// writes it in one step with the administrator's member record and credential.
	EventInstallClaimed          = "install.claimed"
	EventLocalSigninPolicySet    = "tenant.local_signin.set"
	EventTenantRenamed           = "tenant.renamed"
	EventSetupGuideCompletionSet = "setup.guide.completion_set"
	EventSetupIssuerSelected     = "setup.issuer.selected"
	EventKeyBackupConfirmed      = "setup.key_backup.confirmed"
	EventKeyBackupReminder       = "setup.key_backup.reminder"
)

// TenantRenamed changes the operator-visible label, preserving the registration receipt.
type TenantRenamed struct {
	Name string `json:"name"`
}

type LocalSigninPolicySet struct {
	Enabled *bool `json:"enabled"`
}

type SetupGuideCompletionSet struct {
	Completed bool `json:"completed"`
}

type SetupIssuerSelected struct {
	Source string `json:"source"`
	ID     string `json:"id"`
}

// The confirming administrator and time are in the authenticated event envelope.
type KeyBackupConfirmed struct{}

type KeyBackupReminder struct {
	Day int `json:"day"`
}

// Install states.
const (
	InstallStateUnclaimed = "unclaimed"
	InstallStateClaimed   = "claimed"
)

// Setup secret delivery modes.
const (
	SetupDeliveryTerminal  = "terminal"
	SetupDeliveryFile      = "file"
	SetupDeliveryPreseeded = "preseeded"
)

// Setup secret revocation reasons.
const (
	SetupRevokedSuperseded = "superseded"
	SetupRevokedClaimed    = "claimed"
)

// SetupSecretIssued is the payload of install.setup_secret.issued.
type SetupSecretIssued struct {
	SecretID string    `json:"secret_id"`
	Hash     string    `json:"hash"`
	IssuedAt time.Time `json:"issued_at"`
	// ExpiresAt is when the secret stops working.
	ExpiresAt time.Time `json:"expires_at"`
	Delivery  string    `json:"delivery"`
}

// SetupSecretRevoked is the payload of install.setup_secret.revoked.
type SetupSecretRevoked struct {
	SecretID  string    `json:"secret_id"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

// InstallClaimed is the payload of install.claimed.
type InstallClaimed struct {
	SecretID  string    `json:"secret_id"`
	ClaimedBy string    `json:"claimed_by"`
	ClaimedAt time.Time `json:"claimed_at"`
	// ClaimDigest recognizes the claim's own retry: a domain-separated SHA-256
	// over the request's Idempotency-Key, the user name and the setup secret's
	// stored hash. It holds no secret and cannot be searched for a passphrase.
	ClaimDigest string `json:"claim_digest"`
}

// installSetupPrivacyPolicies classifies every field as an opaque exact value,
// except the claiming subject, which names a person.
func installSetupPrivacyPolicies() map[string]events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
	)
	return map[string]events.PrivacyEventPolicy{
		EventLocalSigninPolicySet:    privacyRules(privacyRule("/enabled", opaque)),
		EventTenantRenamed:           privacyRules(privacyRule("/name", events.PrivacyFieldFreeTextClear)),
		EventSetupGuideCompletionSet: privacyRules(privacyRule("/completed", opaque)),
		EventSetupIssuerSelected:     privacyRules(privacyRule("/source", opaque), privacyRule("/id", opaque)),
		EventKeyBackupConfirmed:      privacyRules(),
		EventKeyBackupReminder:       privacyRules(privacyRule("/day", opaque)),
		EventSetupSecretIssued: privacyRules(
			privacyRule("/secret_id", opaque), privacyRule("/hash", opaque), privacyRule("/issued_at", opaque),
			privacyRule("/expires_at", opaque), privacyRule("/delivery", opaque)),
		EventSetupSecretRevoked: privacyRules(
			privacyRule("/secret_id", opaque), privacyRule("/reason", opaque), privacyRule("/revoked_at", opaque)),
		EventInstallClaimed: privacyRules(
			privacyRule("/secret_id", opaque), privacyRule("/claimed_by", exact), privacyRule("/claimed_at", opaque),
			privacyRule("/claim_digest", opaque)),
	}
}

func addInstallSetupPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	for t, p := range installSetupPrivacyPolicies() {
		policies[privacyEventPolicyKey{t, 1}] = p
	}
}

func addInstallSetupPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventSetupSecretIssued, 1}] = privacyPayloadShape[SetupSecretIssued]()
	shapes[privacyEventPolicyKey{EventSetupSecretRevoked, 1}] = privacyPayloadShape[SetupSecretRevoked]()
	shapes[privacyEventPolicyKey{EventLocalSigninPolicySet, 1}] = privacyPayloadShape[LocalSigninPolicySet]()
	shapes[privacyEventPolicyKey{EventTenantRenamed, 1}] = privacyPayloadShape[TenantRenamed]()
	shapes[privacyEventPolicyKey{EventSetupGuideCompletionSet, 1}] = privacyPayloadShape[SetupGuideCompletionSet]()
	shapes[privacyEventPolicyKey{EventSetupIssuerSelected, 1}] = privacyPayloadShape[SetupIssuerSelected]()
	shapes[privacyEventPolicyKey{EventKeyBackupReminder, 1}] = privacyPayloadShape[KeyBackupReminder]()
	shapes[privacyEventPolicyKey{EventKeyBackupConfirmed, 1}] = privacyPayloadShape[KeyBackupConfirmed]()
	shapes[privacyEventPolicyKey{EventInstallClaimed, 1}] = privacyPayloadShape[InstallClaimed]()
}
