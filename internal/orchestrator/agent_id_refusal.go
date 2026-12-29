// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/store"
)

// ErrAgentIDTaken refuses a chain-bound credential under an agent ID that the
// agent broker holds for a workload: an ID belongs to one workload, and a
// signed chain is not a second way to it.
var ErrAgentIDTaken = errors.New("agent ID belongs to another workload. Use an agent ID of your own, or ask an administrator to release it (trstctl-cli broker agents release)")

// RefuseTakenAgentID returns ErrAgentIDTaken for an ID with a broker binding or
// broker certificates. The caller holds the ID's fence (Store.WithBrokerAgent)
// when it goes on to issue.
func RefuseTakenAgentID(ctx context.Context, core *store.Store, tenantID, agentID string) error {
	agent, found, err := core.GetBrokerAgent(ctx, tenantID, agentID)
	if err != nil {
		return err
	}
	if found {
		if agent.State == store.BrokerAgentReleased {
			return nil
		}
		return fmt.Errorf("agent ID %q: %w", agentID, ErrAgentIDTaken)
	}
	history, err := core.ReadBrokerAgentHistory(ctx, tenantID, agentID, BrokerAgentOwnerID(tenantID, agentID))
	if err != nil {
		return err
	}
	if history.Found() {
		return fmt.Errorf("agent ID %q: %w", agentID, ErrAgentIDTaken)
	}
	return nil
}
