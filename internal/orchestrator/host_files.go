// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/projections"
)

// ReleaseHostFile records that an operator handed one installed file over to
// something else. The agent stops watching it at its next heartbeat.
func (o *Orchestrator) ReleaseHostFile(ctx context.Context, tenantID, id string) error {
	payload, err := json.Marshal(projections.AgentManagedFileReleased{ID: id})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventAgentManagedFileReleased, tenantID, payload)
	return err
}
