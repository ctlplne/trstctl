// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
)

// These indexes contain only immutable event envelopes. Boot replay rebuilds
// them before the agent channel serves. A signed report therefore reads the
// exact prior event without invoking Log.Replay's full-history safety preflight
// inside the agent's acknowledgement deadline.
func cloneReceiptEvent(ev eventspec.Event) eventspec.Event {
	ev.Data = append([]byte(nil), ev.Data...)
	return ev
}

func (p *ProgressProjection) hostPreparedReceipt(tenantID, runID, assetID string) (TLSFindingPrepared, bool, error) {
	if p == nil {
		return TLSFindingPrepared{}, false, errors.New("pqcmigration: host receipt projection is unavailable")
	}
	p.mu.RLock()
	ev, found := p.preparedEvents[progressKey{tenantID: tenantID, runID: runID, assetID: assetID}]
	p.mu.RUnlock()
	if !found {
		return TLSFindingPrepared{}, false, nil
	}
	var prepared TLSFindingPrepared
	if err := json.Unmarshal(ev.Data, &prepared); err != nil {
		return TLSFindingPrepared{}, false, err
	}
	return prepared, true, nil
}

func (p *ProgressProjection) hostCompletedReceipt(tenantID, runID, assetID string) (TLSFindingCompleted, bool, error) {
	if p == nil {
		return TLSFindingCompleted{}, false, errors.New("pqcmigration: host receipt projection is unavailable")
	}
	p.mu.RLock()
	ev, found := p.completedEvents[progressKey{tenantID: tenantID, runID: runID, assetID: assetID}]
	p.mu.RUnlock()
	if !found {
		return TLSFindingCompleted{}, false, nil
	}
	var completed TLSFindingCompleted
	if err := decodeReceipt(ev, &completed); err != nil {
		return TLSFindingCompleted{}, false, err
	}
	return completed, true, nil
}

func (p *ProgressProjection) hostRollbackReceipt(tenantID, runID, targetID string) (TLSFindingRollbackCompleted, bool, error) {
	if p == nil {
		return TLSFindingRollbackCompleted{}, false, errors.New("pqcmigration: host receipt projection is unavailable")
	}
	p.mu.RLock()
	ev, found := p.rollbackEvents[progressRollbackKey{tenantID: tenantID, runID: runID, targetID: targetID}]
	p.mu.RUnlock()
	if !found {
		return TLSFindingRollbackCompleted{}, false, nil
	}
	var completed TLSFindingRollbackCompleted
	if err := decodeReceipt(ev, &completed); err != nil {
		return TLSFindingRollbackCompleted{}, false, err
	}
	return completed, true, nil
}

func (p *ProgressProjection) pendingHostReceipt(id string) (eventspec.Event, bool) {
	p.mu.RLock()
	ev, found := p.pendingEvents[id]
	p.mu.RUnlock()
	return cloneReceiptEvent(ev), found
}

func (p *ProgressProjection) retainPendingHostReceipt(ev eventspec.Event) {
	p.mu.Lock()
	if p.pendingEvents == nil {
		p.pendingEvents = map[string]eventspec.Event{}
	}
	p.pendingEvents[ev.ID] = cloneReceiptEvent(ev)
	p.mu.Unlock()
}

func (p *ProgressProjection) clearPendingHostReceipt(id string) {
	p.mu.Lock()
	delete(p.pendingEvents, id)
	p.mu.Unlock()
}

func hostReceiptEventID(tenantID, runID, findingOrTargetID, eventType string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("pqc-host-receipt\x00"+tenantID+"\x00"+
		runID+"\x00"+findingOrTargetID+"\x00"+eventType)).String()
}

// appendHostReceiptEvent gives a repeated signed report one stable event ID.
// A projection failure after append retains the acknowledged envelope in
// memory for retry; a process restart reconstructs it from the immutable log.
// A duplicate broker ACK is checked byte-for-byte before projecting.
func (h HostAgentHooks) appendHostReceiptEvent(ctx context.Context, tenantID, runID, findingOrTargetID,
	eventType string, schemaVersion int, payload any) error {
	return h.appendHostReceiptEventAt(ctx, tenantID, runID, findingOrTargetID, "", eventType, schemaVersion, payload)
}

// appendHostReceiptEventAt appends one receipt at schemaVersion. A receipt that
// names its job by the tenant's reference (C0543) is version ReceiptJobRefSchemaVersion;
// a retained one an older replica wrote names the raw row ID (version 1) and is the
// same receipt. legacyFindingOrTargetID, when set, is the identity an older release
// derived from the raw row ID: the receipt it names is looked up first so one
// signed report keeps one event.
func (h HostAgentHooks) appendHostReceiptEventAt(ctx context.Context, tenantID, runID, findingOrTargetID,
	legacyFindingOrTargetID, eventType string, schemaVersion int, payload any) error {
	if h.Store == nil || h.Log == nil || h.Progress == nil {
		return errors.New("pqcmigration: host receipt requires store, event log, and progress projection")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	id := hostReceiptEventID(tenantID, runID, findingOrTargetID, eventType)
	if legacyFindingOrTargetID != "" {
		legacy := hostReceiptEventID(tenantID, runID, legacyFindingOrTargetID, eventType)
		if _, pending := h.Progress.pendingHostReceipt(legacy); pending {
			id = legacy
		} else if _, found, lookupErr := h.Log.EventByID(ctx, legacy); lookupErr != nil {
			return lookupErr
		} else if found {
			id = legacy
		}
	}
	ev, pending := h.Progress.pendingHostReceipt(id)
	if !pending {
		ev, err = h.Log.Append(ctx, events.Event{ID: id, Type: eventType, TenantID: tenantID, SchemaVersion: schemaVersion, Data: data})
		if err != nil {
			return err
		}
	}
	// An older replica retained the receipt at version 1 with the raw row ID; this
	// one names the reference. They are the same receipt.
	retainedVersion := ev.SchemaVersion
	if retainedVersion == 0 {
		retainedVersion = 1
	}
	sameVersion := retainedVersion == schemaVersion || (schemaVersion == ReceiptJobRefSchemaVersion && retainedVersion == 1)
	if ev.ID != id || ev.Type != eventType || ev.TenantID != tenantID || !sameVersion ||
		!projections.SameOutboxEventBytes(tenantID, ev.Data, data, "job_id") {
		return fmt.Errorf("pqcmigration: host receipt event %s conflicts with its durable predecessor", id)
	}
	h.Progress.retainPendingHostReceipt(ev)
	if err := projections.New(h.Store, WithProgressProjection(h.Progress)).Apply(ctx, ev); err != nil {
		return err
	}
	h.Progress.clearPendingHostReceipt(id)
	return nil
}
