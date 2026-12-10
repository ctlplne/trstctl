// SPDX-License-Identifier: BUSL-1.1

package eventprivacy

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
)

const (
	eventRegistered = "tenant.registered"
	eventOffboarded = "tenant.offboarded"
)

type RequestSource struct {
	Meta events.EnvelopeMetadata
	Body Requested
}
type ActivationSource struct {
	Meta events.EnvelopeMetadata
	Body Activated
}
type HoldClearanceSource struct {
	Meta events.EnvelopeMetadata
	Body HoldClearance
}

type CompletionSource struct {
	Meta   events.EnvelopeMetadata
	JWS    string
	Claims eventprotect.DestructionClaims
}

// Lifetime contains public source authority only. Ordinary name changes may use
// tenant.registered again; the FIRST registration after offboarding is the key
// lifetime. No SQL row or readable registration/offboard body chooses that key.
type Lifetime struct {
	Registration  events.EnvelopeMetadata
	Request       *RequestSource
	Activation    *ActivationSource
	Offboard      *events.EnvelopeMetadata
	Completion    *CompletionSource
	HoldClearance *HoldClearanceSource
}

// HistoryReader is the read-only source view used to select an event-key
// lifetime. Recovery supplies the HMAC-verified artifact view before target
// JetStream is populated; ordinary serving uses events.Log. Implementations
// must pin one finite generation through WithHistoryRead.
type HistoryReader interface {
	WithHistoryRead(context.Context, func(context.Context) error) error
	LastSequence(context.Context) (uint64, error)
	ReplayTenantMetadataTypesThrough(context.Context, string, uint64, uint64, []string,
		func(events.EnvelopeMetadata) error) error
	TenantMetadataByID(context.Context, string, string) (events.EnvelopeMetadata, bool, error)
	EventAtSequence(context.Context, uint64) (events.Event, bool, error)
	ReplayTypesThrough(context.Context, uint64, uint64, []string, func(events.Event) error) error
}

type SourcePolicy struct {
	Log    *events.Log
	Reader HistoryReader
	Trust  *jose.JWKSet
	// VerificationKeys are separately pinned historical public keys.
	VerificationKeys *jose.JWKSet
}

func (policy SourcePolicy) sourceReader() HistoryReader {
	if policy.Reader != nil {
		return policy.Reader
	}
	if policy.Log == nil {
		return nil
	}
	return policy.Log
}

// LatestLifetime returns authority only after the complete finite source fold
// and its final history-generation check succeed. It never caches SQL state.
func (policy SourcePolicy) LatestLifetime(ctx context.Context, tenantID string) (Lifetime, error) {
	var result Lifetime
	err := policy.replayLifetimes(ctx, tenantID, func(lifetime Lifetime) error { result = lifetime; return nil })
	if err != nil {
		return Lifetime{}, err
	}
	return result, nil
}

func (policy SourcePolicy) replayLifetimes(ctx context.Context, tenantID string, visit func(Lifetime) error) error {
	return policy.replayLifetimeCut(ctx, tenantID, nil, visit)
}

// replayLifetimesThrough keeps every tenant fold inside the same captured cut,
// even when another writer appends within the retained history generation.
func (policy SourcePolicy) replayLifetimesThrough(ctx context.Context, tenantID string, head uint64, visit func(Lifetime) error) error {
	return policy.replayLifetimeCut(ctx, tenantID, &head, visit)
}

// A nil cut selects the head inside the same generation that serves the fold.
// A supplied cut, including zero, is the caller's exact finite boundary.
func (policy SourcePolicy) replayLifetimeCut(ctx context.Context, tenantID string, cut *uint64, visit func(Lifetime) error) error {
	reader := policy.sourceReader()
	if reader == nil || tenantID == "" || visit == nil {
		return ErrSource
	}
	if parsed, err := uuid.Parse(tenantID); err == nil && parsed != uuid.Nil {
		tenantID = parsed.String()
	}
	return reader.WithHistoryRead(ctx, func(readCtx context.Context) error {
		var head uint64
		if cut == nil {
			var err error
			head, err = reader.LastSequence(readCtx)
			if err != nil {
				return err
			}
		} else {
			head = *cut
		}
		var current *Lifetime
		var lifetimes []*Lifetime
		byKey := make(map[string]*Lifetime)
		seen := make(map[string]events.EnvelopeMetadata)
		err := reader.ReplayTenantMetadataTypesThrough(readCtx, tenantID, 1, head, []string{eventRegistered, eventOffboarded, EventRequested, EventActivated, EventHoldClearance, EventDestroyed}, func(meta events.EnvelopeMetadata) error {
			if !ControlSchemaVersionKnown(meta.Type, meta.SchemaVersion) {
				return ErrSource
			}
			if first, duplicate := seen[meta.ID]; duplicate {
				// The durable identity index compares complete stored envelopes,
				// including ciphertext, without opening custody. ID/header equality
				// alone would accept a changed historical payload or actor.
				canonical, found, err := reader.TenantMetadataByID(readCtx, tenantID, meta.ID)
				if err != nil {
					return errors.Join(ErrSource, err)
				}
				if !found || canonical.Sequence != first.Sequence || canonical.Type != first.Type ||
					canonical.SchemaVersion != first.SchemaVersion || !canonical.Time.Equal(first.Time) ||
					canonical.DeclaredKeyID != first.DeclaredKeyID {
					return ErrSource
				}
				return nil
			}
			seen[meta.ID] = meta
			switch meta.Type {
			case eventRegistered:
				if current == nil || current.Offboard != nil {
					current = &Lifetime{Registration: meta}
					lifetimes = append(lifetimes, current)
				}
				return nil
			case eventOffboarded:
				if current == nil || current.Offboard != nil {
					return ErrSource
				}
				copy := meta
				current.Offboard = &copy
				return nil
			}
			if current == nil {
				return ErrSource
			}
			// Check public metadata BEFORE a logical read. An encrypted control
			// must not recursively ask the controller to resolve its own key.
			if meta.DeclaredKeyID != "" {
				return ErrSource
			}
			event, found, err := reader.EventAtSequence(readCtx, meta.Sequence)
			if err != nil {
				return err
			}
			eventTenant, tenantErr := uuid.Parse(event.TenantID)
			if !found || event.ID != meta.ID || event.Type != meta.Type || tenantErr != nil || eventTenant.String() != tenantID || !event.Time.Equal(meta.Time) {
				return ErrSource
			}
			switch meta.Type {
			case EventRequested:
				request, err := ParseRequested(tenantID, event.Data)
				if err != nil || request.RegistrationIdentity != current.Registration.ID || event.ID != RequestedEventID(request) {
					return ErrSource
				}
				if current.Request != nil {
					if current.Request.Body != request || current.Request.Meta.ID != meta.ID || !current.Request.Meta.Time.Equal(meta.Time) {
						return ErrSource
					}
					return nil
				}
				if current.Offboard != nil {
					return ErrSource
				}
				current.Request = &RequestSource{Meta: meta, Body: request}
			case EventActivated:
				activation, err := ParseActivated(event)
				// The request must be retained EARLIER in this tenant's lifetime:
				// a version 2 activation carries no position to prove it, so the
				// fold's own stream order does (a request that follows the
				// activation is not yet current here and is refused).
				if err != nil || current.Request == nil || activation.Requested() != current.Request.Body || !activation.NamesRequest(current.Request.Meta) ||
					current.Request.Meta.Sequence >= meta.Sequence || activation.SchemaVersion != meta.SchemaVersion {
					return ErrSource
				}
				if current.Activation != nil {
					if current.Activation.Meta.ID != meta.ID || !current.Activation.Meta.Time.Equal(meta.Time) || current.Activation.Meta.SchemaVersion != meta.SchemaVersion || current.Activation.Body.Creation.Digest() != activation.Creation.Digest() {
						return ErrSource
					}
					return nil
				}
				if current.Offboard != nil {
					return ErrSource
				}
				current.Activation = &ActivationSource{Meta: meta, Body: activation}
				if prior, exists := byKey[activation.KeyID]; exists && prior != current {
					return ErrSource
				}
				byKey[activation.KeyID] = current
			case EventHoldClearance:
				clearance, err := ParseHoldClearance(event)
				if err != nil {
					return ErrSource
				}
				target := byKey[clearance.Request.Ref.ID]
				if target == nil || !matchesLifetimeDestruction(*target, clearance.Request) {
					return ErrSource
				}
				if target.HoldClearance != nil && target.HoldClearance.Meta.ID != meta.ID {
					return ErrSource
				}
				if target.HoldClearance == nil {
					target.HoldClearance = &HoldClearanceSource{Meta: meta, Body: clearance}
				}
			case EventDestroyed:
				completion, err := ParseDestroyed(event)
				if err != nil {
					return ErrSource
				}
				claims, err := policy.verifyDestructionReceipt(completion.JWS)
				if err != nil {
					return ErrSource
				}
				// A retained old lifetime may finish after a newer registration.
				// Route only pinned signed coordinates, never the current SQL row.
				target := byKey[claims.Request.Ref.ID]
				if target == nil || target.Activation == nil || target.Offboard == nil ||
					!matchesLifetimeDestruction(*target, claims.Request) || event.Time.Before(claims.RemovedAt) {
					return ErrSource
				}
				if target.Completion != nil && (target.Completion.Meta.ID != meta.ID || target.Completion.JWS != completion.JWS) {
					return ErrSource
				}
				if target.Completion == nil {
					target.Completion = &CompletionSource{Meta: meta, JWS: completion.JWS, Claims: claims}
				}
			default:
				return ErrSource
			}
			return nil
		})
		if err != nil {
			return err
		}
		// Publish complete lifetime results only after the finite source fold;
		// a later terminal record can still belong to an earlier lifetime.
		for _, lifetime := range lifetimes {
			if err := visit(*lifetime); err != nil {
				return err
			}
		}
		return nil
	})
}

func matchesLifetimeDestruction(lifetime Lifetime, request eventprotect.DestructionRequest) bool {
	expected, err := NewDestructionRequest(lifetime)
	if err != nil || !request.OffboardedAt.Equal(expected.OffboardedAt) || !request.NotBefore.Equal(expected.NotBefore) {
		return false
	}
	request.OffboardedAt, request.NotBefore = expected.OffboardedAt, expected.NotBefore
	return request == expected
}
