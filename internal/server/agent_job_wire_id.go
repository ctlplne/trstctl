// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// Agent jobs are rows of the outbox table every tenant shares, so a job's row
// ID counts every tenant's activity. An agent is a tenant's machine: it is
// given, signs and sends back the tenant's own scrambling of that number, the
// same one the tenant's API responses show (M0067). The row ID is used only
// inside the control plane.

// agentWireJobID is the job ID an agent of tenantID sees for an outbox row.
func agentWireJobID(tenantID string, rowID int64) int64 {
	return tenantview.MaskID(tenantID, tenantview.OutboxID, rowID)
}

// agentJobRequest returns a copy of an agent's request with its job ID turned
// back into the outbox row it stands for. jobID names the copy's job ID field.
// ok is false when the ID is not one this deployment made for the tenant: a
// guessed number, another tenant's ID, or a raw row ID.
//
// The request is copied, not changed, so a caller that sends the same request
// value again still sends the ID it holds.
func agentJobRequest[T any](tenantID string, req *T, jobID func(*T) *int64) (*T, bool) {
	scoped := *req
	field := jobID(&scoped)
	rowID, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, *field)
	if !ok || rowID <= 0 {
		return nil, false
	}
	*field = rowID
	return &scoped, true
}

// maskedAgentEventData returns a copy of an agent audit event's payload with its
// job_id shown as the tenant's own scrambled ID (C0543, M0067). The audit chain
// hashes the payload, so the number has to be scrambled before the event is
// appended; events appended earlier keep the row ID they were written with.
// These audit events have no internal reader, so nothing needs the row ID back.
func maskedAgentEventData(tenantID string, data map[string]any) map[string]any {
	raw, ok := data["job_id"]
	if !ok {
		return data
	}
	var row int64
	switch v := raw.(type) {
	case int64:
		row = v
	case int:
		row = int64(v)
	default:
		return data
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	out["job_id"] = agentWireJobID(tenantID, row)
	return out
}

// sameRetainedOutboxRow reports whether an event's outbox field, in either
// shape (the tenant's keyed reference or the raw row ID an older replica or
// older release wrote), names the row (C0543).
func sameRetainedOutboxRow(tenantID string, field, row int64) bool {
	got, ok := projections.OutboxRowID(tenantID, field)
	return ok && got == row
}
