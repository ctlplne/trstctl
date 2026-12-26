// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/gate"
	"trstctl.com/trstctl/internal/decommission/record"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/signing"
)

type outboxPayload struct {
	CommandEventID string      `json:"command_event_id"`
	Requested      RequestedV1 `json:"requested"`
}

type Handler struct {
	log        *events.Log
	projection *Projection
	signer     editionseam.GatedDestruction
	authorizer signing.SignTokenProvider
}

func NewOutboxFactory(projection *Projection) editionseam.LicensedOutboxFactory {
	return func(deps editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		return &Handler{log: deps.Log, projection: projection, signer: deps.GatedDestruction, authorizer: deps.DestructionAuthorizer}, nil
	}
}

func (h *Handler) DeliverLicensed(ctx context.Context, message orchestrator.Message) (bool, error) {
	if message.Destination != DestinationRetirement {
		return false, nil
	}
	if h == nil || h.log == nil || h.projection == nil {
		return true, ErrProjectionMissing
	}
	if h.signer == nil {
		return true, ErrSignerUnavailable
	}
	payload, err := decodeOutboxPayload(message.Payload)
	if err != nil {
		return true, err
	}
	if payload.CommandEventID != message.IdempotencyKey || payload.Requested.TenantID != message.TenantID {
		return true, fmt.Errorf("%w: outbox identity mismatch", ErrInvalidCommand)
	}
	state, found, err := h.projection.Fetch(ctx, message.TenantID, payload.Requested.KeyID)
	if err != nil {
		return true, err
	}
	if !found || state.CommandEventID != payload.CommandEventID {
		// A newer command froze later dependency evidence. This old effect is
		// intentionally complete as a no-op; retrying it can never become safe or
		// change the active projection.
		return true, nil
	}
	if state.Status == StatusRefused || state.Status == StatusDestroyed {
		return true, nil
	}

	tenantEvents, laterRegistration, err := h.replayEvidence(ctx, payload.Requested)
	if err != nil {
		return true, err
	}
	if laterRegistration {
		return true, fmt.Errorf("%w: a dependent was registered after the frozen evidence head", ErrCommandConflict)
	}
	if err := verifyFrozenCommand(payload.Requested, tenantEvents); err != nil {
		return true, err
	}
	segment, err := gate.EncodeLedgerSegment(payload.Requested.FinalEpoch, tenantEvents)
	if err != nil {
		return true, err
	}
	approvals, err := EncodeApprovals(payload.Requested.KeyClass, payload.Requested.Approvals, payload.Requested.ApprovalSignatures...)
	if err != nil {
		return true, err
	}
	finalization, err := EncodeFinalizationContext(payload.CommandEventID, payload.Requested)
	if err != nil {
		return true, err
	}
	request := signing.GatedDestroyRequest{
		TenantID: payload.Requested.TenantID, Handle: payload.Requested.SignerHandle,
		SubjectRef: payload.Requested.KeyID, AssertedFinalEpoch: payload.Requested.FinalEpoch,
		LedgerPosition: payload.Requested.LedgerPosition, TenantPosition: payload.Requested.TenantPosition,
		RequiredSet: payload.Requested.RequiredSet, RequiredSetDigest: payload.Requested.RequiredSetDigest,
		SatisfactionEvidence: segment, Approvals: approvals,
		AuditChainHead: payload.Requested.AuditChainHead, Context: finalization,
	}
	decision, err := h.authorizeAndDestroy(ctx, request)
	if err != nil {
		return true, err
	}
	if !decision.Approved {
		if len(decision.RefusalRecord) == 0 {
			return true, fmt.Errorf("%w: signer returned an unsigned refusal", ErrInvalidCommand)
		}
		event, err := EncodeRefused(RefusedV1{
			TenantID: payload.Requested.TenantID, KeyID: payload.Requested.KeyID,
			CommandEventID: payload.CommandEventID, FinalEpoch: payload.Requested.FinalEpoch,
			LedgerPosition: payload.Requested.LedgerPosition, TenantPosition: payload.Requested.TenantPosition,
			RefusalRecord: decision.RefusalRecord, SignerEvidence: decision.Evidence,
		})
		if err != nil {
			return true, err
		}
		event.ID = TerminalEventID(payload.CommandEventID, StatusRefused)
		if _, err := h.appendAndProject(ctx, event); err != nil {
			return true, err
		}
		return true, nil
	}

	signed, err := record.DecodeRecord(decision.Evidence)
	if err != nil {
		return true, fmt.Errorf("%w: signer approval omitted the full record: %v", ErrInvalidCommand, err)
	}
	if err := verifyRecordBinding(payload, signed); err != nil {
		return true, err
	}
	event, err := EncodeRecorded(RecordedV1{
		TenantID: payload.Requested.TenantID, KeyID: payload.Requested.KeyID,
		CommandEventID: payload.CommandEventID, Record: signed,
	})
	if err != nil {
		return true, err
	}
	event.ID = TerminalEventID(payload.CommandEventID, StatusDestroyed)
	_, err = h.appendAndProject(ctx, event)
	return true, err
}

func (h *Handler) authorizeAndDestroy(ctx context.Context, request signing.GatedDestroyRequest) (signing.GatedDestroyDecision, error) {
	if h == nil || h.signer == nil || h.authorizer == nil {
		return signing.GatedDestroyDecision{}, fmt.Errorf("%w: independent destruction authorizer or signer is unavailable", ErrSignerUnavailable)
	}
	intent, err := signing.GatedDestroyIntent(request)
	if err != nil {
		return signing.GatedDestroyDecision{}, err
	}
	token, err := h.authorizer.Authorize(intent)
	if err != nil {
		return signing.GatedDestroyDecision{}, err
	}
	request.Authorization = token
	decision, err := h.signer.GatedDestroy(ctx, request)
	secret.Wipe(token)
	return decision, err
}

var errFrozenPrefixReached = errors.New("vdec retirement: frozen prefix reached")

// replayTenantFrame returns exactly the tenant's first TenantPosition events
// and whether a registration for the key followed them. The deployment position
// that bounds the second read is the stream position of the last frozen event,
// recovered here from the retained log; it appears in no artifact.
func (h *Handler) replayTenantFrame(ctx context.Context, requested RequestedV1) ([]eventspec.Event, bool, error) {
	var tenantEvents []eventspec.Event
	laterRegistration := false
	err := h.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := h.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		var frozenStream uint64
		err = h.log.ReplayTenantThrough(readCtx, requested.TenantID, 1, head, func(ev events.Event) error {
			if ev.TenantID != requested.TenantID {
				return nil
			}
			tenantEvents = append(tenantEvents, ev)
			if uint64(len(tenantEvents)) == requested.TenantPosition {
				frozenStream = ev.Sequence
				return errFrozenPrefixReached
			}
			return nil
		})
		if err != nil && !errors.Is(err, errFrozenPrefixReached) {
			return err
		}
		if uint64(len(tenantEvents)) != requested.TenantPosition || frozenStream == 0 {
			return fmt.Errorf("%w: the frozen event prefix is no longer retained", ErrInvalidCommand)
		}
		registrationTypes := append([]string{depstate.TypeDependencyRegistered}, depstate.CARegistrationEventTypes()...)
		return h.log.ReplayTenantTypesThrough(readCtx, requested.TenantID, frozenStream+1, head, registrationTypes,
			func(ev events.Event) error {
				found, err := registersKey(ev, requested.KeyID)
				laterRegistration = laterRegistration || found
				return err
			})
	})
	return tenantEvents, laterRegistration, err
}

func registersKey(ev events.Event, keyID string) (bool, error) {
	caRegistrations, err := depstate.CARegistrations(ev)
	if err != nil {
		return false, err
	}
	for _, registration := range caRegistrations {
		if registration.KeyID == keyID {
			return true, nil
		}
	}
	if ev.Type != depstate.TypeDependencyRegistered {
		return false, nil
	}
	payload, err := depstate.Decode(ev)
	if err != nil {
		return false, err
	}
	registered, ok := payload.(depstate.DependencyRegisteredV1)
	return ok && registered.KeyID == keyID, nil
}

func (h *Handler) replayEvidence(ctx context.Context, requested RequestedV1) ([]eventspec.Event, bool, error) {
	if requested.TenantPosition != 0 {
		return h.replayTenantFrame(ctx, requested)
	}
	var tenantEvents []eventspec.Event
	laterRegistration := false
	// The frozen audit-chain proof still needs every tenant event through the
	// command's exact position. Only the later registration refusal can select
	// a narrow subject. One history grant keeps both reads on one generation.
	err := h.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		if err := h.log.ReplayTenantThrough(readCtx, requested.TenantID, 1, requested.LedgerPosition, func(ev events.Event) error {
			if ev.TenantID == requested.TenantID {
				tenantEvents = append(tenantEvents, ev)
			}
			return nil
		}); err != nil {
			return err
		}
		head, err := h.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		registrationTypes := append([]string{depstate.TypeDependencyRegistered}, depstate.CARegistrationEventTypes()...)
		return h.log.ReplayTenantTypesThrough(readCtx, requested.TenantID,
			requested.LedgerPosition+1, head, registrationTypes,
			func(ev events.Event) error {
				caRegistrations, err := depstate.CARegistrations(ev)
				if err != nil {
					return err
				}
				for _, registration := range caRegistrations {
					if registration.KeyID == requested.KeyID {
						laterRegistration = true
					}
				}
				if ev.Type != depstate.TypeDependencyRegistered {
					return nil
				}
				payload, err := depstate.Decode(ev)
				if err != nil {
					return err
				}
				registered, ok := payload.(depstate.DependencyRegisteredV1)
				if ok && registered.KeyID == requested.KeyID {
					laterRegistration = true
				}
				return nil
			})
	})
	return tenantEvents, laterRegistration, err
}

func verifyFrozenCommand(requested RequestedV1, tenantEvents []eventspec.Event) error {
	if requested.TenantPosition != 0 {
		return verifyFrozenTenantFrame(requested, tenantEvents)
	}
	projection, err := depstate.Fold(tenantEvents)
	if err != nil {
		return err
	}
	state, found := projection.Lookup(requested.TenantID, requested.KeyID)
	if !found || len(state.Registered) == 0 {
		return fmt.Errorf("%w: frozen dependency state is absent", ErrInvalidCommand)
	}
	required, err := gate.RequiredSetBytes(state)
	if err != nil {
		return err
	}
	digest, err := gate.RequiredSetDigest(state)
	if err != nil {
		return err
	}
	if !bytes.Equal(required, requested.RequiredSet) || !bytes.Equal(digest, requested.RequiredSetDigest) ||
		!bytes.Equal(gate.AuditChainHead(tenantEvents), requested.AuditChainHead) ||
		!bytes.Equal(CompletionDigest(tenantEvents,
			depstate.TypeReprotectionCompleted, depstate.TypeDependencyReleased,
			depstate.TypeDependencyErasureDesignated, depstate.TypeRevocationCompleted), requested.CompletionEventsDigest) ||
		!bytes.Equal(CompletionDigest(tenantEvents, depstate.TypeRevocationCompleted), requested.RevocationCompletionDigest) {
		return fmt.Errorf("%w: frozen event/audit evidence digest mismatch", ErrInvalidCommand)
	}
	return nil
}

func verifyFrozenTenantFrame(requested RequestedV1, tenantEvents []eventspec.Event) error {
	if uint64(len(tenantEvents)) != requested.TenantPosition {
		return fmt.Errorf("%w: frozen event prefix length differs", ErrInvalidCommand)
	}
	state, ordinal, found, err := gate.FoldKeyTenantFrame(requested.TenantID, requested.KeyID, tenantEvents)
	if err != nil {
		return err
	}
	if !found || len(state.Registered) == 0 {
		return fmt.Errorf("%w: frozen dependency state is absent", ErrInvalidCommand)
	}
	required, err := gate.RequiredSetBytesTenant(state, ordinal)
	if err != nil {
		return err
	}
	if !bytes.Equal(required, requested.RequiredSet) ||
		!bytes.Equal(crypto.SHA256Sum(required), requested.RequiredSetDigest) ||
		!bytes.Equal(gate.AuditChainHeadTenant(tenantEvents), requested.AuditChainHead) ||
		!bytes.Equal(CompletionDigestTenant(tenantEvents,
			depstate.TypeReprotectionCompleted, depstate.TypeDependencyReleased,
			depstate.TypeDependencyErasureDesignated, depstate.TypeRevocationCompleted), requested.CompletionEventsDigest) ||
		!bytes.Equal(CompletionDigestTenant(tenantEvents, depstate.TypeRevocationCompleted), requested.RevocationCompletionDigest) {
		return fmt.Errorf("%w: frozen event/audit evidence digest mismatch", ErrInvalidCommand)
	}
	return nil
}

func verifyRecordBinding(payload outboxPayload, signed record.SignedRecord) error {
	c := signed.Commitment
	wantAudit := hex.EncodeToString(payload.Requested.AuditChainHead)
	if c.TenantID != payload.Requested.TenantID || c.StableKeyID != payload.Requested.KeyID ||
		c.FinalEpoch != payload.Requested.FinalEpoch ||
		!bytes.Equal(c.CompletionEventsDigest, payload.Requested.CompletionEventsDigest) ||
		!bytes.Equal(c.RequiredSetDigest, payload.Requested.RequiredSetDigest) ||
		!bytes.Equal(c.RevocationCompletionDigest, payload.Requested.RevocationCompletionDigest) ||
		c.AuditChainHead != wantAudit {
		return fmt.Errorf("%w: destruction record is not bound to the exact command", ErrInvalidCommand)
	}
	return nil
}

func (h *Handler) appendAndProject(ctx context.Context, wanted events.Event) (events.Event, error) {
	canonical, found, err := h.log.EventByID(ctx, wanted.ID)
	if err != nil {
		return events.Event{}, err
	}
	if !found {
		canonical, err = h.log.Append(ctx, wanted)
		if err != nil {
			return events.Event{}, err
		}
	}
	if canonical.ID != wanted.ID || canonical.Type != wanted.Type || canonical.TenantID != wanted.TenantID ||
		canonical.SchemaVersion != wanted.SchemaVersion || !bytes.Equal(canonical.Data, wanted.Data) {
		// A prior terminal event wins. Project and return it when it is the exact
		// command's valid terminal fact; never overwrite retained evidence.
		if canonical.ID != wanted.ID || canonical.Type != wanted.Type || canonical.TenantID != wanted.TenantID {
			return events.Event{}, ErrCommandConflict
		}
	}
	if err := h.projection.Apply(ctx, canonical); err != nil {
		return events.Event{}, err
	}
	return canonical, nil
}

func decodeOutboxPayload(raw []byte) (outboxPayload, error) {
	var payload outboxPayload
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return outboxPayload{}, fmt.Errorf("%w: decode outbox command: %v", ErrInvalidCommand, err)
	}
	payload.CommandEventID = strings.TrimSpace(payload.CommandEventID)
	if payload.CommandEventID == "" {
		return outboxPayload{}, ErrInvalidCommand
	}
	if err := payload.Requested.Validate(); err != nil {
		return outboxPayload{}, err
	}
	return payload, nil
}
