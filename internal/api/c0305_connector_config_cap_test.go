// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestC0305ConnectorTargetConfigIsCapped proves a connector target config cannot
// outgrow the audit archive-signing limit.
func TestC0305ConnectorTargetConfigIsCapped(t *testing.T) {
	big, _ := json.Marshal(map[string]any{"name": "t", "connector": "nginx",
		"config": map[string]string{"note": strings.Repeat("a", maxIdentityAttributesBytes)}})
	_, err := parseDeploymentTargetRequest(big)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize config = %v, want 413", err)
	}
}
