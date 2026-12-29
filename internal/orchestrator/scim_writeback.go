// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/projections"
)

// DestinationSCIMWriteback is the outbox destination of a directory writeback
// (A73): a change an operator made in trstctl to a member the directory
// provisioned, to be written to the directory's own SCIM endpoint by the
// licensed worker. Control-plane work; no agent claims it.
const DestinationSCIMWriteback = "scim.writeback"

// SCIMProvisionerActorRole is the actor role the SCIM handler stamps on the
// changes it applies. A change with this actor came from the directory and is
// never written back to it.
const SCIMProvisionerActorRole = "scim-provisioner"

// SCIMWritebackIntent names the member whose current state the worker writes
// back; it carries no member data, the worker reads the projected row.
type SCIMWritebackIntent struct {
	Subject       string `json:"subject"`
	Change        string `json:"change"`
	SourceEventID string `json:"source_event_id"`
}

// RecordSCIMWriteback appends the outcome of one writeback as audit evidence.
func (o *Orchestrator) RecordSCIMWriteback(ctx context.Context, tenantID string, recorded projections.SCIMWritebackRecorded) error {
	payload, err := json.Marshal(recorded)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventSCIMWritebackRecorded, tenantID, payload)
	return err
}
