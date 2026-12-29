// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
)

// RecordBrokerAgentBound records the workload that an agent ID belongs to from
// its first use, or from the certificates it already has.
func (o *Orchestrator) RecordBrokerAgentBound(ctx context.Context, tenantID string, bound projections.BrokerAgentBound) error {
	return o.recordBrokerAgent(ctx, projections.EventBrokerAgentBound, tenantID, bound)
}

// RecordBrokerAgentRegistered records a person's registration or change.
func (o *Orchestrator) RecordBrokerAgentRegistered(ctx context.Context, tenantID string, registered projections.BrokerAgentRegistered) error {
	return o.recordBrokerAgent(ctx, projections.EventBrokerAgentRegistered, tenantID, registered)
}

// RecordBrokerAgentReleased records that nobody holds the ID any more.
func (o *Orchestrator) RecordBrokerAgentReleased(ctx context.Context, tenantID string, ended projections.BrokerAgentEnded) error {
	return o.recordBrokerAgent(ctx, projections.EventBrokerAgentReleased, tenantID, ended)
}

// RecordBrokerAgentWithdrawn records that an agent was withdrawn.
func (o *Orchestrator) RecordBrokerAgentWithdrawn(ctx context.Context, tenantID string, ended projections.BrokerAgentEnded) error {
	return o.recordBrokerAgent(ctx, projections.EventBrokerAgentWithdrawn, tenantID, ended)
}

func (o *Orchestrator) recordBrokerAgent(ctx context.Context, eventType, tenantID string, payload any) error {
	// A withdrawal stops an agent and a binding follows from the workload's own proof. The
	// other two say which workload may have an identity.
	if eventType == projections.EventBrokerAgentRegistered || eventType == projections.EventBrokerAgentReleased {
		if err := authz.MayWrite(ctx, tenantID, "which workload an agent ID belongs to"); err != nil {
			return err
		}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, data)
	return err
}

var brokerAgentOwnerNamespace = uuid.MustParse("d05321d7-6867-5c89-90d6-3a7b0f0a6103")

// BrokerAgentOwnerID is the owner record that the broker keeps for an agent ID.
func BrokerAgentOwnerID(tenantID, agentID string) string {
	return uuid.NewSHA1(brokerAgentOwnerNamespace, []byte(tenantID+"\x00"+agentID)).String()
}
