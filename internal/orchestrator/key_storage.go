// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// RecordKeyStorage records what a device said about the key in use of a
// destination. commandKey names the job that asked, so that its report sent
// again is not a second reading.
func (o *Orchestrator) RecordKeyStorage(ctx context.Context, tenantID, targetID, source, commandKey string, r connector.KeyReading) error {
	return o.emitKeyStorage(ctx, tenantID, projections.EventKeyStorageRead, commandKey, projections.KeyStorageRead{
		TargetID: targetID, Storage: string(r.Storage), Said: r.Said, Why: r.Why,
		Device: r.Device, Binding: r.Binding, Object: r.Object, Source: source})
}

// AllowSoftwareKey records an administrator's permission.
func (o *Orchestrator) AllowSoftwareKey(ctx context.Context, tenantID, commandKey string, allowed projections.SoftwareKeyAllowed) error {
	return o.emitKeyStorage(ctx, tenantID, projections.EventSoftwareKeyAllowed, commandKey, allowed)
}

// WithdrawSoftwareKey ends it.
func (o *Orchestrator) WithdrawSoftwareKey(ctx context.Context, tenantID, commandKey, targetID string) error {
	return o.emitKeyStorage(ctx, tenantID, projections.EventSoftwareKeyWithdrawn, commandKey,
		projections.SoftwareKeyWithdrawn{TargetID: targetID})
}

func (o *Orchestrator) emitKeyStorage(ctx context.Context, tenantID, eventType, commandKey string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(eventType+"\x00"+tenantID+"\x00"+commandKey+"\x00"+string(data))).String()
	_, err = o.emitPrepared(ctx, events.Event{ID: id, Type: eventType, TenantID: tenantID, Data: data})
	return err
}
