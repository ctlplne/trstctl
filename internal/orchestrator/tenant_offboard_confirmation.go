// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"reflect"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

type offboardConfirmationKey struct{}
type offboardConfirmationGrant struct {
	active                          atomic.Bool
	source                          *events.Log
	store                           *store.Store
	tenantID, requestID, offboardID string
	positions                       eventprivacy.OffboardConfirmation
	confirmedAt                     time.Time
}

// WithTenantOffboardConfirmation runs the registration-bound core command.
// Only its verified return, including SQL commit or exact receiver recovery,
// can authorize a public acknowledgement of the original Provider request.
func (o *Orchestrator) WithTenantOffboardConfirmation(ctx context.Context, cmd TenantOffboardCommand, requestID string,
	visit func(context.Context, events.Event) error) error {
	if o == nil || o.log == nil || o.store == nil || visit == nil {
		return ErrIdempotencyConflict
	}
	request, found, err := o.log.EventByID(ctx, requestID)
	if err != nil {
		return err
	}
	var payload struct {
		Erasure struct {
			RegistrationIdentity string       `json:"registration_identity"`
			RegistrationAbsent   bool         `json:"registration_absent"`
			Actor                events.Actor `json:"actor"`
		} `json:"erasure"`
	}
	if !found || request.ID != requestID || request.Sequence == 0 || request.SensitiveErased ||
		request.Type != eventprivacy.ProviderErasureRequested || request.TenantID != cmd.TenantID || request.SchemaVersion != 1 ||
		json.Unmarshal(request.Data, &payload) != nil || payload.Erasure.RegistrationAbsent ||
		payload.Erasure.RegistrationIdentity != cmd.RegistrationIdentity || payload.Erasure.Actor.Subject == "" ||
		!reflect.DeepEqual(canonicalTenantActor(payload.Erasure.Actor), tenantRegistrationActor(ctx)) {
		return ErrIdempotencyConflict
	}
	erased, err := o.OffboardTenant(ctx, cmd)
	if err != nil {
		return err
	}
	if request.Sequence >= erased.Sequence {
		return ErrIdempotencyConflict
	}
	grant := &offboardConfirmationGrant{source: o.log, store: o.store, tenantID: cmd.TenantID, requestID: request.ID,
		offboardID: erased.ID, confirmedAt: time.Now().UTC().Truncate(time.Microsecond), positions: eventprivacy.OffboardConfirmation{RequestSequence: request.Sequence, OffboardSequence: erased.Sequence}}
	data, err := json.Marshal(grant.positions)
	if err != nil {
		return err
	}
	confirmation := events.Event{ID: eventprivacy.OffboardCompletionPrefix + request.ID, Type: eventprivacy.ProviderErasureCompleted,
		TenantID: cmd.TenantID, SchemaVersion: 2, Time: grant.confirmedAt, Data: data}
	if _, _, err := eventprivacy.ParseOffboardConfirmation(confirmation); err != nil {
		return err
	}
	grant.active.Store(true)
	defer grant.active.Store(false)
	return visit(context.WithValue(events.ContextWithoutActor(ctx), offboardConfirmationKey{}, grant), confirmation)
}

// TenantOffboardConfirmationVerified binds the short-lived grant to this
// running store, source generation's current offboard, and both exact positions.
func TenantOffboardConfirmationVerified(ctx context.Context, st *store.Store, log *events.Log, event events.Event, requestID, offboardID string, positions eventprivacy.OffboardConfirmation) bool {
	grant, _ := ctx.Value(offboardConfirmationKey{}).(*offboardConfirmationGrant)
	return grant != nil && grant.active.Load() && grant.source == log && grant.store == st && grant.tenantID == event.TenantID && event.Time.Equal(grant.confirmedAt) &&
		grant.requestID == requestID && grant.offboardID == offboardID && grant.positions == positions
}
