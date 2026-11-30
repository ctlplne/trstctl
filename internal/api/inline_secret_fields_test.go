// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

func TestInlineSecretGuardKeepsProjectIdentifier(t *testing.T) {
	if containsInlineSecret(map[string]any{"project_key": "NHI"}) {
		t.Fatal("project identifier rejected as credential material")
	}
	for _, field := range []string{"private_key", "api_key", "token", "password"} {
		if !containsInlineSecret(map[string]any{field: "value"}) {
			t.Fatalf("credential field %q accepted inline", field)
		}
	}
}
