// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// N0025 limits on a published key.
const (
	// MaxSPIFFEUpstreamJWTKeyLifetime bounds how far ahead a key may expire.
	// SPIRE's JWT signing keys live about as long as its CA (a day by
	// default); a key outliving this is not a rotating SPIRE key.
	MaxSPIFFEUpstreamJWTKeyLifetime = 30 * 24 * time.Hour
	// MaxSPIFFEUpstreamJWTKeysPerPublisher caps the served keys one publisher
	// holds in its trust domain, and MaxSPIFFEUpstreamJWTKeysPerTrustDomain
	// caps all publishers in it.
	MaxSPIFFEUpstreamJWTKeysPerPublisher   = 16
	MaxSPIFFEUpstreamJWTKeysPerTrustDomain = 64
)

// SPIFFEUpstreamJWTKeyInput is a JWT signing key a SPIRE server publishes
// through the trstctl upstream authority plugin (A205). The trust domain comes
// from the publisher's upstream standing approval at CAAuthorityID, never from
// the caller.
type SPIFFEUpstreamJWTKeyInput struct {
	CAAuthorityID string
	KeyID         string
	PublicKeyDER  []byte
	// ExpiresAt is required: in the future, within MaxSPIFFEUpstreamJWTKeyLifetime
	// and within the approval's validity.
	ExpiresAt *time.Time
	Tainted   bool
}

// InvalidSPIFFEUpstreamJWTKeyError is a key the projection would refuse.
type InvalidSPIFFEUpstreamJWTKeyError struct{ Reason string }

func (e *InvalidSPIFFEUpstreamJWTKeyError) Error() string { return "orchestrator: " + e.Reason }

// ErrSPIFFEUpstreamJWTKeyConflict refuses a key ID already published with a
// different public key, expiry, publisher or trust domain, or revoked.
var ErrSPIFFEUpstreamJWTKeyConflict = errors.New("orchestrator: that JWT key ID is published with a different key, expiry or publisher, or is revoked")

// ErrSPIFFEUpstreamJWTKeyNoApproval refuses a caller without an active
// upstream standing approval at the named authority.
var ErrSPIFFEUpstreamJWTKeyNoApproval = errors.New("orchestrator: the caller holds no active upstream standing approval at that authority")

// ErrSPIFFEUpstreamJWTKeyLimit refuses a key beyond the live-key caps.
var ErrSPIFFEUpstreamJWTKeyLimit = errors.New("orchestrator: too many live JWT keys for this publisher or trust domain")

// ErrSPIFFEUpstreamJWTKeyForbidden refuses a revocation by a caller whose
// approval covers another trust domain.
var ErrSPIFFEUpstreamJWTKeyForbidden = errors.New("orchestrator: that JWT key belongs to another trust domain")

// ErrSPIFFEUpstreamJWTKeyNotFound reports a key that is not published.
var ErrSPIFFEUpstreamJWTKeyNotFound = errors.New("orchestrator: no such published JWT key")

// SPIFFEUpstreamJWTKeyScope is whose keys a caller may see: the trust domains
// of its active standing approvals, or every trust domain for an operator
// without one.
type SPIFFEUpstreamJWTKeyScope struct {
	TrustDomains []string
	All          bool
}

func callerSubject(ctx context.Context) string {
	if actor, ok := events.ActorFromContext(ctx); ok {
		return actor.Subject
	}
	return ""
}

// PublishSPIFFEUpstreamJWTKey records a SPIRE server's JWT signing key and
// returns the unexpired keys of its trust domain, the set a server adds to its
// bundle. The caller must hold an unrevoked, unexpired upstream standing
// approval at the named authority; the key takes that approval's trust domain.
// Publishing a key already recorded changes nothing, except that it may taint
// the key; the same ID with a different key, expiry or publisher is refused.
func (o *Orchestrator) PublishSPIFFEUpstreamJWTKey(ctx context.Context, tenantID string, in SPIFFEUpstreamJWTKeyInput) ([]store.SPIFFEUpstreamJWTKey, error) {
	principal := callerSubject(ctx)
	if principal == "" {
		return nil, ErrSPIFFEUpstreamJWTKeyNoApproval
	}
	if _, err := uuid.Parse(in.CAAuthorityID); err != nil {
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "ca_authority_id must be the UUID of the CA authority the SPIRE server's standing approval is at"}
	}
	pl := projections.SPIFFEUpstreamJWTKeyPublished{
		KeyID: strings.TrimSpace(in.KeyID), PublicKey: in.PublicKeyDER, Tainted: in.Tainted,
	}
	if in.ExpiresAt != nil {
		expires := in.ExpiresAt.UTC().Truncate(time.Second)
		pl.ExpiresAt = &expires
	}
	if err := projections.ValidateSPIFFEUpstreamJWTKeyPublished(pl); err != nil {
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: err.Error()}
	}
	now := time.Now()
	approval, ok, err := o.store.ActiveCAUpstreamStandingApprovalFor(ctx, tenantID, in.CAAuthorityID, principal, now)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrSPIFFEUpstreamJWTKeyNoApproval
	}
	pl.TrustDomain, pl.CAID, pl.ApprovalID = approval.TrustDomain, approval.CAID, approval.ID
	served := func() ([]store.SPIFFEUpstreamJWTKey, error) {
		return o.store.ListSPIFFEUpstreamJWTKeys(ctx, tenantID, time.Now(), []string{approval.TrustDomain}, false)
	}
	current, err := o.store.GetSPIFFEUpstreamJWTKey(ctx, tenantID, pl.KeyID)
	switch {
	case err == nil:
		adopt := current.TrustDomain == ""
		if current.RevokedAt != nil || !bytes.Equal(current.PublicKeyDER, pl.PublicKey) ||
			(!adopt && (current.TrustDomain != pl.TrustDomain || current.PublishedBy != principal || !sameOptionalTime(current.ExpiresAt, pl.ExpiresAt))) {
			return nil, ErrSPIFFEUpstreamJWTKeyConflict
		}
		if !adopt && (current.Tainted || !pl.Tainted) {
			return served()
		}
	case !store.IsNotFound(err):
		return nil, err
	}
	// A new key, an adopted older key, or a taint: the expiry rules apply.
	if pl.ExpiresAt == nil {
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "a JWT key needs an expiry (expires_at)"}
	}
	switch {
	case !pl.ExpiresAt.After(now):
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "the JWT key's expires_at must be in the future"}
	case pl.ExpiresAt.After(now.Add(MaxSPIFFEUpstreamJWTKeyLifetime)):
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "the JWT key's expires_at is more than 30 days ahead"}
	case pl.ExpiresAt.After(approval.ExpiresAt):
		return nil, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "the JWT key outlives the standing approval it is published under"}
	}
	if err != nil { // no such key yet: count against the caps
		byPublisher, inDomain, cerr := o.store.CountLiveSPIFFEUpstreamJWTKeys(ctx, tenantID, pl.TrustDomain, principal, now)
		if cerr != nil {
			return nil, cerr
		}
		if byPublisher >= MaxSPIFFEUpstreamJWTKeysPerPublisher || inDomain >= MaxSPIFFEUpstreamJWTKeysPerTrustDomain {
			return nil, ErrSPIFFEUpstreamJWTKeyLimit
		}
	}
	data, err := json.Marshal(pl)
	if err != nil {
		return nil, err
	}
	if _, err := o.emit(ctx, projections.EventSPIFFEUpstreamJWTKeyPublished, tenantID, data); err != nil {
		if errors.Is(err, store.ErrSPIFFEUpstreamJWTKeyConflict) {
			return nil, ErrSPIFFEUpstreamJWTKeyConflict
		}
		return nil, err
	}
	return served()
}

// RevokeSPIFFEUpstreamJWTKey removes a published key from the served set. A
// caller holding an active standing approval may revoke only keys of its own
// trust domain; revoking a revoked key changes nothing.
func (o *Orchestrator) RevokeSPIFFEUpstreamJWTKey(ctx context.Context, tenantID, keyID, reason string) (store.SPIFFEUpstreamJWTKey, error) {
	keyID, reason = strings.TrimSpace(keyID), strings.TrimSpace(reason)
	if reason == "" || len(reason) > 1024 {
		return store.SPIFFEUpstreamJWTKey{}, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "a revocation needs a reason of at most 1024 characters"}
	}
	current, err := o.store.GetSPIFFEUpstreamJWTKey(ctx, tenantID, keyID)
	if store.IsNotFound(err) {
		return store.SPIFFEUpstreamJWTKey{}, ErrSPIFFEUpstreamJWTKeyNotFound
	}
	if err != nil {
		return store.SPIFFEUpstreamJWTKey{}, err
	}
	scope, err := o.SPIFFEUpstreamJWTKeyScopeFor(ctx, tenantID, "")
	if err != nil {
		return store.SPIFFEUpstreamJWTKey{}, err
	}
	if !scope.All && !slices.Contains(scope.TrustDomains, current.TrustDomain) {
		return store.SPIFFEUpstreamJWTKey{}, ErrSPIFFEUpstreamJWTKeyForbidden
	}
	if current.RevokedAt != nil {
		return current, nil
	}
	data, err := json.Marshal(projections.SPIFFEUpstreamJWTKeyRevoked{KeyID: keyID, Reason: reason})
	if err != nil {
		return store.SPIFFEUpstreamJWTKey{}, err
	}
	if _, err := o.emit(ctx, projections.EventSPIFFEUpstreamJWTKeyRevoked, tenantID, data); err != nil {
		return store.SPIFFEUpstreamJWTKey{}, err
	}
	return o.store.GetSPIFFEUpstreamJWTKey(ctx, tenantID, keyID)
}

// SPIFFEUpstreamJWTKeyScopeFor says which trust domains the caller may see. A
// caller that names an authority is scoped to its approval there, and refused
// without one; a caller that names none and holds approvals anywhere is scoped
// to the trust domains of every approval it was ever granted (a lapsed approval
// never turns a SPIRE server's token into an operator); a principal never
// granted one is an operator and sees all.
func (o *Orchestrator) SPIFFEUpstreamJWTKeyScopeFor(ctx context.Context, tenantID, caAuthorityID string) (SPIFFEUpstreamJWTKeyScope, error) {
	principal := callerSubject(ctx)
	now := time.Now()
	if caAuthorityID != "" {
		if _, err := uuid.Parse(caAuthorityID); err != nil {
			return SPIFFEUpstreamJWTKeyScope{}, &InvalidSPIFFEUpstreamJWTKeyError{Reason: "ca_authority_id must be a UUID"}
		}
		approval, ok, err := o.store.ActiveCAUpstreamStandingApprovalFor(ctx, tenantID, caAuthorityID, principal, now)
		if err != nil {
			return SPIFFEUpstreamJWTKeyScope{}, err
		}
		if !ok {
			return SPIFFEUpstreamJWTKeyScope{}, ErrSPIFFEUpstreamJWTKeyNoApproval
		}
		return SPIFFEUpstreamJWTKeyScope{TrustDomains: []string{approval.TrustDomain}}, nil
	}
	domains, err := o.store.UpstreamTrustDomainsForPrincipal(ctx, tenantID, principal)
	if err != nil {
		return SPIFFEUpstreamJWTKeyScope{}, err
	}
	if len(domains) == 0 {
		return SPIFFEUpstreamJWTKeyScope{All: true}, nil
	}
	return SPIFFEUpstreamJWTKeyScope{TrustDomains: domains}, nil
}

// ListSPIFFEUpstreamJWTKeys lists the served keys in the caller's scope.
func (o *Orchestrator) ListSPIFFEUpstreamJWTKeys(ctx context.Context, tenantID string, scope SPIFFEUpstreamJWTKeyScope) ([]store.SPIFFEUpstreamJWTKey, error) {
	return o.store.ListSPIFFEUpstreamJWTKeys(ctx, tenantID, time.Now(), scope.TrustDomains, scope.All)
}

func sameOptionalTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}
