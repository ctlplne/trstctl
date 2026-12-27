// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"
	"testing"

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
	target := store.DeploymentTarget{Type: "nginx", Config: []byte(`{"executor":"agent","required_agent_id":"11111111-1111-4111-8111-111111111111"}`)}
	host, needs := (&API{}).migrationNeeds(context.Background(), "tenant", target)
	if host != "" || len(needs) != 1 || needs[0].Kind != migration.NeedAgent || needs[0].Name != unnamedAgent || needs[0].Ready {
		t.Errorf("assessment without agents:read = %q %+v", host, needs)
	}
}
