// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// N0099: an AI endpoint with a fragment is refused.
func TestN0099AIEndpointRefusesFragment(t *testing.T) {
	if errs := validateAIEndpoint("ai.model.endpoint", "https://models.example.test/v1#frag", true); len(errs) == 0 {
		t.Fatal("fragment accepted")
	}
	if errs := validateAIEndpoint("ai.model.endpoint", "https://models.example.test/v1", true); len(errs) != 0 {
		t.Fatalf("plain endpoint refused: %v", errs)
	}
}
