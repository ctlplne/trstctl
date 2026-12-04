// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

// TestN0038ManualDiscoveryCannotAssertCollectorFindings proves a manual source
// config cannot carry the finding kinds that draw access edges in the graph.
func TestN0038ManualDiscoveryCannotAssertCollectorFindings(t *testing.T) {
	for _, kind := range []string{"cloud_access_key", " Secret_Store_API_Key "} {
		cfg := json.RawMessage(`{"findings":[{"kind":"` + kind + `","ref":"AKIAEXAMPLE"}]}`)
		_, err := validateDiscoverySourceRequest(discoverySourceRequest{Kind: "network", Name: "manual", Config: cfg})
		if err == nil {
			t.Fatalf("finding kind %q was accepted in a manual source", kind)
		}
	}
	if err := refuseReservedManualFindingKinds(map[string]json.RawMessage{"findings": json.RawMessage(`[{"kind":"certificate"}]`)}); err != nil {
		t.Fatalf("an ordinary finding kind was refused: %v", err)
	}
}
