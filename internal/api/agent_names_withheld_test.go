// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

// A caller without agents:read learns neither the name of an agent nor whether it reports,
// from a waiting step of a migration run or from the assessment before one.
func TestAgentNamesAndStateAreWithheldWithoutTheRight(t *testing.T) {
	for _, reason := range []string{waitAgentRemoved, waitAgentQuiet, waitAgentWorking, waitAgent} {
		wait := migrationWait{Reason: reason, AgentName: "web-01", Detail: "agent web-01 is not reporting"}
		withholdAgent(&wait)
		if wait.AgentName != "" || wait.Reason != waitAgent || strings.Contains(wait.Detail, "web-01") {
			t.Errorf("%s: %+v", reason, wait)
		}
	}
	wait := migrationWait{Reason: waitDeliveryFailed, AgentName: "web-01", Detail: "the job stopped"}
	withholdAgent(&wait)
	if wait.AgentName != "" || wait.Reason != waitDeliveryFailed {
		t.Errorf("a failed delivery: %+v", wait)
	}
	seen := time.Now()
	for _, waits := range []OrderedRolloutWaiting{
		{Agent: "web-01", LastSeenAt: &seen, Why: "agent web-01 has not taken the job", LookAt: "the agent has never connected"},
		{Agent: "web-01", LastSeenAt: &seen, Why: "the firewall is not connected to Panorama", LookAt: "bring it back"},
	} {
		why := waits.Why
		withholdRolloutAgent(&waits)
		if waits.Agent != "" || waits.LastSeenAt != nil || strings.Contains(waits.Why+waits.LookAt, "web-01") || strings.Contains(waits.LookAt, "never connected") {
			t.Errorf("a run that waits: %+v", waits)
		}
		if strings.Contains(why, "firewall") && waits.Why != why {
			t.Errorf("what is no word about an agent was withheld: %+v", waits)
		}
	}
	permission := orderedRolloutPermission{DestinationID: "d", Agent: "web-01", Device: "fw:443", Entry: `{"receivers":[{"agent":"web-01"}]}`}
	if withholdRolloutPermissionAgent(&permission); permission.Agent != "" || strings.Contains(permission.Entry, "web-01") || !strings.Contains(permission.Entry, "NAME-OF-THAT-AGENT") || permission.Device != "fw:443" {
		t.Errorf("a permission on a host: %+v", permission)
	}
	target := store.DeploymentTarget{Type: "nginx", Config: []byte(`{"executor":"agent","required_agent_id":"11111111-1111-4111-8111-111111111111"}`)}
	host, needs := (&API{}).migrationNeeds(context.Background(), "tenant", target)
	if host != "" || len(needs) != 1 || needs[0].Kind != migration.NeedAgent || needs[0].Name != unnamedAgent || needs[0].Ready {
		t.Errorf("assessment without agents:read = %q %+v", host, needs)
	}
}
