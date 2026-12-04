// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// TestC0504PoolRefusesDeploymentConfiguredGateway: a tenant pool cannot
// include the gateway that a deployment-configured target is pinned to.
func TestC0504PoolRefusesDeploymentConfiguredGateway(t *testing.T) {
	s := &pamService{
		databases: map[pamDatabaseID]*pamDatabaseTarget{
			{tenantID: "t1", targetType: pamTargetPostgres, id: "db"}: {cfg: PAMDatabaseTarget{GatewayAgentID: "gw-db"}},
		},
		sshTargets: map[pamTargetID]PAMSSHTarget{{tenantID: "t1", id: "ssh"}: {GatewayAgentID: "gw-ssh"}},
	}
	for _, id := range []string{"gw-db", "gw-ssh"} {
		_, err := s.savePAMGatewayPool(context.Background(), "t1", "alice", api.PAMGatewayPool{
			Name: "p", Members: []api.PAMGatewayMember{{AgentID: id, Address: "127.0.0.1:1"}}})
		if !errors.Is(err, api.ErrPAMInvalid) {
			t.Fatalf("gateway %s: err = %v, want ErrPAMInvalid", id, err)
		}
	}
	if s.operatorGatewayBinding("t2", "gw-db") || s.operatorGatewayBinding("t1", "other") {
		t.Fatal("binding leaked across tenants or agents")
	}
}
