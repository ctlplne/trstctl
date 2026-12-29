// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/projections"
)

// RecordWorkloadIdentityIssued puts an identity handed to a workload on record.
func (o *Orchestrator) RecordWorkloadIdentityIssued(ctx context.Context, tenantID string, issued projections.WorkloadIdentityIssued) error {
	return o.recordWorkload(ctx, projections.EventWorkloadIdentityIssued, tenantID, issued)
}

// RecordWorkloadIdentityRevoked revokes certificates of an identity and holds it.
func (o *Orchestrator) RecordWorkloadIdentityRevoked(ctx context.Context, tenantID string, revoked projections.WorkloadIdentityRevoked) error {
	return o.recordWorkload(ctx, projections.EventWorkloadIdentityRevoked, tenantID, revoked)
}

// RecordWorkloadIdentityReleased ends a hold.
func (o *Orchestrator) RecordWorkloadIdentityReleased(ctx context.Context, tenantID string, released projections.WorkloadIdentityReleased) error {
	return o.recordWorkload(ctx, projections.EventWorkloadIdentityReleased, tenantID, released)
}

// RecordWorkloadHostSynced notes which entries a host agent has taken.
func (o *Orchestrator) RecordWorkloadHostSynced(ctx context.Context, tenantID string, synced projections.WorkloadHostSynced) error {
	return o.recordWorkload(ctx, projections.EventWorkloadHostSynced, tenantID, synced)
}

func (o *Orchestrator) recordWorkload(ctx context.Context, eventType, tenantID string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, data)
	return err
}
