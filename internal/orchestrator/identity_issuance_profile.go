// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// retainedIdentityProfile resolves the policy selected by the first accepted
// issuance when no explicit profile attribute exists. One indexed lookup and
// one exact event read avoid scanning the log
// on every renewal. Explicit identity attributes still take precedence.
func (o *Orchestrator) retainedIdentityProfile(ctx context.Context, tenantID, identityID string) (string, error) {
	return o.readRetainedIdentityProfile(ctx, tenantID, identityID, o.store)
}

type identityProfileReader interface {
	IdentityInitialIssuance(context.Context, string, string) (store.IdentityTransition, bool, error)
	GetProfileVersion(context.Context, string, string, int) (store.ProfileRecord, error)
	GetActiveProfile(context.Context, string, string) (store.ProfileRecord, error)
}

// IdentityIssuanceCommand reads who asked for the identity's first certificate and the
// approval that the request spent, from the accepted command itself. Both are empty for an
// identity that was not issued yet.
func (o *Orchestrator) IdentityIssuanceCommand(ctx context.Context, tenantID, identityID string) (string, *store.OperationApprovalUse, error) {
	event, payload, found, err := o.initialIssuanceEvent(ctx, tenantID, identityID, o.store)
	if err != nil || !found || event.Actor == nil {
		return "", nil, err
	}
	return event.Actor.Subject, payload.Approval, nil
}

// initialIssuanceEvent reads and checks the event that first issued the identity.
func (o *Orchestrator) initialIssuanceEvent(ctx context.Context, tenantID, identityID string, reader identityProfileReader) (events.Event, transitionPayload, bool, error) {
	var none events.Event
	var payload transitionPayload
	initial, found, err := reader.IdentityInitialIssuance(ctx, tenantID, identityID)
	if err != nil || !found {
		return none, payload, false, err
	}
	if o.log == nil {
		return none, payload, false, fmt.Errorf("orchestrator: identity issuance policy event log is unavailable")
	}
	event, found, err := o.log.EventAtSequence(ctx, initial.Seq)
	if err != nil {
		return none, payload, false, fmt.Errorf("orchestrator: read identity issuance policy evidence: %w", err)
	}
	if !found || event.Sequence != initial.Seq || event.TenantID != tenantID || event.Type != projections.EventIdentityIssued {
		return none, payload, false, fmt.Errorf("orchestrator: identity %s issuance policy evidence is missing or does not match its tenant", identityID)
	}
	if err := projections.ValidateLifecycleApprovalEvent(event); err != nil {
		return none, payload, false, fmt.Errorf("orchestrator: invalid identity issuance policy evidence: %w", err)
	}
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		return none, payload, false, fmt.Errorf("orchestrator: decode identity issuance policy evidence: %w", err)
	}
	if payload.IdentityID != identityID || payload.From != StateRequested || payload.To != StateIssued || payload.IdempotencyKey != initial.IdempotencyKey {
		return none, payload, false, fmt.Errorf("orchestrator: identity %s issuance policy evidence names a different command", identityID)
	}
	return event, payload, true, nil
}

func (o *Orchestrator) readRetainedIdentityProfile(ctx context.Context, tenantID, identityID string, reader identityProfileReader) (string, error) {
	event, payload, found, err := o.initialIssuanceEvent(ctx, tenantID, identityID, reader)
	if err != nil || !found {
		return "", err
	}
	var binding *store.OperationApprovalIssuanceBinding
	switch event.SchemaVersion {
	case projections.LifecycleIssuanceEventSchemaVersion:
		binding = payload.Issuance
	case projections.LifecycleApprovalEventSchemaVersion:
		binding = payload.Approval.Issuance
	case projections.LifecycleCompletedSideEffectEventSchemaVersion:
		// ValidateLifecycleApprovalEvent checked the completed ca.issue
		// receipt and rejected any embedded approval or policy binding.
		// The host proved completion only. Let the caller apply the
		// configured policy for the next operation.
		return "", nil
	default:
		// Historical transitions predate reviewed profile bindings. They cannot
		// gain policy authority by carrying a field their schema did not define.
		if payload.Issuance != nil || payload.Approval != nil || event.SchemaVersion > projections.LifecycleSideEffectEventSchemaVersion {
			return "", fmt.Errorf("orchestrator: unsupported identity issuance policy evidence schema")
		}
		return "", nil
	}
	if binding == nil || strings.TrimSpace(binding.ProfileName) == "" {
		return "", nil
	}
	if _, err := binding.EvidenceRefs(); err != nil {
		return "", fmt.Errorf("orchestrator: incomplete identity issuance policy evidence: %w", err)
	}
	original, err := reader.GetProfileVersion(ctx, tenantID, binding.ProfileName, binding.ProfileVersion)
	if err != nil {
		return "", fmt.Errorf("orchestrator: resolve identity's original certificate policy: %w", err)
	}
	if original.ID != binding.ProfileID || store.ProfileSpecDigest(original.Spec) != binding.ProfileSpecDigest {
		return "", fmt.Errorf("orchestrator: identity's original certificate policy evidence drifted")
	}
	// Follow this policy's active revision for the next command. The original
	// approval is evidence of selection, not authority to spend it again.
	return binding.ProfileName, nil
}
