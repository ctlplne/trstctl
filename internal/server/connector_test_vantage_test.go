// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// A test of a host-agent target is queued for the agent, also where the control plane's registry
// does not know the family; a family the registry does not know and no agent carries stays with
// the control plane.
func TestConnectorTestOfAHostTargetRunsOnItsAgent(t *testing.T) {
	registry := connector.NewRegistry()
	for _, family := range []string{"nginx", "apache", "java-keystore"} {
		if got := connectorTestVantage(registry, store.DeploymentTarget{Type: family}); got != connector.VantageHostAgent {
			t.Errorf("test of a %s target runs on %q; want the host agent", family, got)
		}
	}
	if got := connectorTestVantage(registry, store.DeploymentTarget{Type: "unknown-family"}); got != connector.VantageControlPlane {
		t.Errorf("test of an unknown family runs on %q; want the control plane", got)
	}
}
