// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestN0020ApplianceTargetsRefuseCleartextEndpoints proves an appliance target
// cannot be saved with an http:// management endpoint.
func TestN0020ApplianceTargetsRefuseCleartextEndpoints(t *testing.T) {
	for _, connector := range []string{"cisco", "f5", "fortigate", "paloalto", "netscaler", "a10", "kemp"} {
		_, err := validateDeploymentTargetRequest(deploymentTargetRequest{
			Name: "edge", Connector: connector, Config: json.RawMessage(`{"endpoint":"http://appliance.example.test:8443"}`),
		})
		ae, ok := err.(*apiError)
		if !ok || ae.status != http.StatusBadRequest {
			t.Fatalf("%s: err = %v, want a 400 for an http:// endpoint", connector, err)
		}
	}
	for _, config := range []string{
		`{"endpoint":"https://appliance.example.test"}`,
		`{"endpoint":"appliance.example.test:443"}`,
		`{"endpoint":"http://127.0.0.1:8443"}`,
	} {
		if _, err := validateDeploymentTargetRequest(deploymentTargetRequest{Name: "edge", Connector: "f5", Config: json.RawMessage(config)}); err != nil {
			t.Fatalf("config %s was refused: %v", config, err)
		}
	}
}
