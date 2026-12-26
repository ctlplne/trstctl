// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
)

const erasureCompletionPrefix = eventprivacy.OffboardCompletionPrefix

// This witness is appended only after the core command (or metadata-only
// transaction) has returned verified completion. The earlier erase event can
// precede SQL commit and is not itself proof that deletion finished. Retrying
// after losing this witness first re-verifies the same registration-bound erase.
// Its projection records a receipt only; it never changes a newer customer.
func (o *TenantOffboarder) recordErasureCompletion(ctx context.Context, requested events.Event, request AuthorityEvent, now time.Time) error {
	// The log returns times in UTC, and the bytes below are compared with what
	// is rebuilt from that time.
	now = now.UTC()
	id := erasureCompletionPrefix + requested.ID
	canonical, found, err := o.log.EventByID(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: inspect deletion completion: %v", ErrMutationPersistence, err)
	}
	if !found {
		data, err := legacyErasureCompletionData(request, now)
		if err != nil {
			return err
		}
		actor := request.Erasure.Actor
		canonical, err = o.log.Append(ctx, events.Event{ID: id, Type: AuditTenantErasureCompleted,
			TenantID: requested.TenantID, Time: now, SchemaVersion: events.DefaultSchemaVersion, Actor: &actor, Data: data})
		if err != nil {
			return fmt.Errorf("%w: retain deletion completion: %v", ErrMutationPersistence, err)
		}
	}
	return o.applyLegacyErasureCompletion(ctx, requested, request, canonical)
}

func legacyErasureCompletionData(request AuthorityEvent, now time.Time) ([]byte, error) {
	completion := request
	tenant := *request.Tenant
	tenant.Status, tenant.UpdatedAt = TenantOffboarded, now
	completion.Tenant, completion.EffectiveAt = &tenant, now
	completion.Audit.Type, completion.Audit.At = AuditTenantErasureCompleted, now
	data, err := json.Marshal(completion)
	if err != nil {
		return nil, fmt.Errorf("%w: encode deletion completion: %v", ErrMutationPersistence, err)
	}
	return data, nil
}

func (o *TenantOffboarder) applyLegacyErasureCompletion(ctx context.Context, requested events.Event, request AuthorityEvent, canonical events.Event) error {
	data, err := legacyErasureCompletionData(request, canonical.Time)
	if err != nil {
		return err
	}
	if canonical.ID != erasureCompletionPrefix+requested.ID || canonical.Type != AuditTenantErasureCompleted || canonical.TenantID != requested.TenantID ||
		canonical.SchemaVersion != events.DefaultSchemaVersion || !bytes.Equal(canonical.Data, data) {
		return ErrMutationConflict
	}
	if err := o.mutations.projection.Apply(ctx, canonical); err != nil {
		return fmt.Errorf("%w: project deletion completion: %v", ErrMutationPersistence, err)
	}
	return nil
}

// Preserve a pre-upgrade receipt. Every new registered-customer completion
// uses the closed, actor-free envelope issued by the verified core command.
func (o *TenantOffboarder) recordRegisteredErasureCompletion(ctx context.Context, requested events.Event, request AuthorityEvent, confirmation events.Event) error {
	canonical, found, err := o.log.EventByID(ctx, confirmation.ID)
	if err != nil {
		return fmt.Errorf("%w: inspect deletion completion: %v", ErrMutationPersistence, err)
	}
	if found && canonical.SchemaVersion == 1 {
		return o.applyLegacyErasureCompletion(ctx, requested, request, canonical)
	}
	if !found {
		canonical, err = o.log.Append(ctx, confirmation)
		if err != nil {
			return fmt.Errorf("%w: retain deletion completion: %v", ErrMutationPersistence, err)
		}
	}
	if _, _, err := eventprivacy.ParseOffboardConfirmation(canonical); err != nil || canonical.ID != confirmation.ID ||
		canonical.TenantID != confirmation.TenantID || !bytes.Equal(canonical.Data, confirmation.Data) {
		return ErrMutationConflict
	}
	if err := o.mutations.projection.Apply(ctx, canonical); err != nil {
		return fmt.Errorf("%w: project deletion completion: %v", ErrMutationPersistence, err)
	}
	return nil
}
