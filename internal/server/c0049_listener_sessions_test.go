// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// C0049: a session count from a host that cannot see the listener is not
// admitted as session proof.
func TestC0049SessionCountFromAnotherNamespaceIsNotAdmitted(t *testing.T) {
	for _, connector := range []string{relay.KubernetesSecretConnector, " K8S_Secret "} {
		if listenerSessionsAdmissible(relay.DeployIntent{Connector: connector}) {
			t.Fatalf("a session count for connector %q was admitted", connector)
		}
	}
	for _, connector := range []string{"nginx", "haproxy", ""} {
		if !listenerSessionsAdmissible(relay.DeployIntent{Connector: connector}) {
			t.Fatalf("a session count for connector %q was dropped", connector)
		}
	}
}
