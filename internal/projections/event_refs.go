// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"fmt"

	"trstctl.com/trstctl/internal/tenantview"
)

// Event references (C0543, M0067). New events carry a tenant's keyed
// reference for an outbox row or agent job instead of the deployment-wide row
// ID; events written earlier keep the raw ID. The read models and store SQL
// keep raw row IDs, so every reader resolves a payload value through
// OutboxRowID before using it as a key. The fields that hold such a value are
// named OutboxRef (or JobRef) so a reader that skips the resolution does not
// compile.

// EventOutboxRef is the value a new event carries for outbox row id.
func EventOutboxRef(tenantID string, id int64) int64 {
	return tenantview.EncodeRef(tenantID, tenantview.OutboxID, id)
}

// EventOutboxRefPtr is EventOutboxRef for an optional field.
func EventOutboxRefPtr(tenantID string, id int64) *int64 {
	ref := EventOutboxRef(tenantID, id)
	return &ref
}

// OutboxRowID resolves an event's outbox field, in either shape, to the raw
// outbox row ID. ok is false for a value this deployment did not make for the
// tenant.
func OutboxRowID(tenantID string, ref int64) (int64, bool) {
	return tenantview.DecodeRef(tenantID, tenantview.OutboxID, ref)
}

// OutboxRowIDPtr resolves an optional field. A nil field stays nil.
func OutboxRowIDPtr(tenantID string, ref *int64) (*int64, error) {
	if ref == nil {
		return nil, nil
	}
	id, ok := OutboxRowID(tenantID, *ref)
	if !ok {
		return nil, fmt.Errorf("projections: outbox reference is not one this deployment made for the tenant")
	}
	return &id, nil
}

// SameOutboxEventBytes reports whether two payloads of one event are equal
// when the named outbox fields are read as the rows they stand for: an event
// written by an older replica (raw ID) and the one this replica would append
// (reference) are the same event.
func SameOutboxEventBytes(tenantID string, a, b []byte, fields ...string) bool {
	return tenantview.SameEventRefs(tenantID, tenantview.OutboxID, a, b, fields...)
}

// EventOutboxRefOf is EventOutboxRefPtr for a row ID that may be unset: a nil
// row stays nil.
func EventOutboxRefOf(tenantID string, id *int64) *int64 {
	if id == nil {
		return nil
	}
	return EventOutboxRefPtr(tenantID, *id)
}
