// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/tenantview"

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
