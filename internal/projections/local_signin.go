// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// Local sign-in events: the administrator's passphrase kept in this control
// plane. The credential event carries the Argon2id hash exactly as
// api_token.created carries a token hash; it never carries the passphrase.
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
)

// Why a local credential was set.
const (
	LocalCredentialReasonClaim  = "claim"
	LocalCredentialReasonChange = "change"
)

// LocalCredentialSet is the payload of auth.local.credential.set.
type LocalCredentialSet struct {
	Subject string `json:"subject"`
	// Hash is the encoded Argon2id hash ($argon2id$...), never the passphrase.
	Hash   string    `json:"hash"`
	SetAt  time.Time `json:"set_at"`
	Reason string    `json:"reason"`
	// ChangeDigest recognizes a retry of the same change: a domain-separated
	// SHA-256 over the Idempotency-Key and the subject. Empty for a claim.
	ChangeDigest string `json:"change_digest"`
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

func init() {
	for _, t := range []string{EventLocalCredentialSet, EventLocalCredentialRemoved, EventLocalSignInSucceeded, EventLocalSignInFailuresSummary} {
		knownSchemaVersions[t] = map[int]bool{1: true}
	}
}

// applyLocalSignInTx projects the credential events and accepts the audit-only ones.
func (p *Projector) applyLocalSignInTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventLocalCredentialSet:
		var pl LocalCredentialSet
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalCredentialSetTx(ctx, tx, e.TenantID, pl.Subject, pl.Hash, pl.ChangeDigest, pl.SetAt)
	case EventLocalCredentialRemoved:
		var pl LocalCredentialRemoved
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalCredentialRemovedTx(ctx, tx, e.TenantID, pl.Subject)
	case EventLocalSignInSucceeded:
		var pl LocalSignInSucceeded
		return true, decode(e, &pl)
	case EventLocalSignInFailuresSummary:
		var pl LocalSignInFailuresSummary
		return true, decode(e, &pl)
	}
	return false, nil
}

// localSignInPrivacyPolicies classifies every field. The subject is a user name,
// which is personal data (exact, like a member's subject); the hash is opaque,
// like a token hash.
func localSignInPrivacyPolicies() map[string]events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
	)
	return map[string]events.PrivacyEventPolicy{
		EventLocalCredentialSet: privacyRules(
			privacyRule("/subject", exact), privacyRule("/hash", opaque), privacyRule("/set_at", opaque),
			privacyRule("/reason", opaque), privacyRule("/change_digest", opaque)),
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
}

func addLocalSignInPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventLocalCredentialSet, 1}] = privacyPayloadShape[LocalCredentialSet]()
	shapes[privacyEventPolicyKey{EventLocalCredentialRemoved, 1}] = privacyPayloadShape[LocalCredentialRemoved]()
	shapes[privacyEventPolicyKey{EventLocalSignInSucceeded, 1}] = privacyPayloadShape[LocalSignInSucceeded]()
	shapes[privacyEventPolicyKey{EventLocalSignInFailuresSummary, 1}] = privacyPayloadShape[LocalSignInFailuresSummary]()
}
