// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// DeclareIncident records an incident that a person opens. The same command key is the same
// incident.
func (o *Orchestrator) DeclareIncident(ctx context.Context, tenantID, commandKey string, declared projections.IncidentDeclared) (string, error) {
	if o == nil || o.log == nil || o.store == nil {
		return "", errors.New("incident declaration is not configured")
	}
	declared.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("incident-declared\x00"+tenantID+"\x00"+commandKey)).String()
	raw, err := json.Marshal(declared)
	if err != nil {
		return "", err
	}
	_, err = o.emitPrepared(ctx, events.Event{ID: declared.ID, TenantID: tenantID, Type: projections.EventIncidentDeclared, Data: raw})
	return declared.ID, err
}

// StartIncidentTracking records once for a registration of a tenant that its revocations for
// compromise open incidents from here on.
func (o *Orchestrator) StartIncidentTracking(ctx context.Context, tenantID string, registeredAt int64) error {
	if o == nil || o.log == nil || o.store == nil {
		return errors.New("incident tracking is not configured")
	}
	_, err := o.emitPrepared(ctx, events.Event{ID: uuid.NewSHA1(uuid.NameSpaceOID, fmt.Appendf(nil, "incident-tracking-started\x00%s\x00%d", tenantID, registeredAt)).String(),
		TenantID: tenantID, Type: projections.EventIncidentTrackingStarted, Data: []byte(`{}`)})
	return err
}

// CloseDeclaredIncident records a person's closing note and what was still open.
func (o *Orchestrator) CloseDeclaredIncident(ctx context.Context, tenantID string, closed projections.IncidentDeclarationClosed) error {
	if o == nil || o.log == nil || o.store == nil {
		return errors.New("incident closure is not configured")
	}
	raw, err := json.Marshal(closed)
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("incident-declaration-closed\x00"+tenantID+"\x00"+closed.ID)).String()
	_, err = o.emitPrepared(ctx, events.Event{ID: id, TenantID: tenantID, Type: projections.EventIncidentDeclarationClosed, Data: raw})
	return err
}
