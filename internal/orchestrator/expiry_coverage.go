// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var ErrExpiryCoverageChanged = errors.New("expiry coverage changed during review")
var ErrExpiryCoverageContacts = errors.New("expiry coverage requires a verified responder and backup")

// ChangeExpiryCoverage serializes competing edits, including removal and
// reactivation of the same person. The console never supplies an address.
func (o *Orchestrator) ChangeExpiryCoverage(ctx context.Context, tenant, actor, responder, previous string, owners *notify.ExpiryOwners) (store.ExpiryCoverage, error) {
	var out store.ExpiryCoverage
	if tenant == "" || actor == "" {
		return out, ErrExpiryCoverageContacts
	}
	err := o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		current, err := o.store.ExpiryCoverage(lockCtx, tenant)
		if err != nil {
			return err
		}
		if current.Revision != previous {
			return ErrExpiryCoverageChanged
		}
		now := time.Now().UTC()
		if responder != "" {
			owner, err := o.store.GetOwner(lockCtx, tenant, responder)
			if store.IsNotFound(err) {
				return ErrExpiryCoverageContacts
			}
			if err != nil {
				return err
			}
			ready, err := owners.InterimPairReady(lockCtx, tenant, owner, now)
			if err != nil {
				return err
			}
			if !ready {
				return ErrExpiryCoverageContacts
			}
			responder = owner.ID
		}
		if current.ResponderID == responder {
			out = current
			return nil
		}
		payload, err := json.Marshal(store.ExpiryCoverageChanged{ResponderID: responder, ActorRef: privacyref.SubjectRef(tenant, actor)})
		if err != nil {
			return err
		}
		// The revision is also the event ID. The default log ID is a NUID,
		// whereas the operator contract and revision column use UUIDs.
		ev, err := o.emitPrepared(lockCtx, events.Event{ID: uuid.NewString(), Type: projections.EventExpiryCoverageChanged, TenantID: tenant, Time: now, Data: payload})
		if err == nil {
			out = store.ExpiryCoverage{ResponderID: responder, Revision: ev.ID}
		}
		return err
	})
	return out, err
}
