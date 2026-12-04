// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// TestC0338InventoryRedactsLegacyAttackPathMetadata proves the NHI inventory
// shows a legacy attack-path finding without its refused origin or raw
// provider failure text.
func TestC0338InventoryRedactsLegacyAttackPathMetadata(t *testing.T) {
	raw := `{"address":"10.0.0.1","reason":"the provider could not be read: read https://mgmt.cloud.example/subscriptions/abc-123/vms: dial tcp: refused","credential_refused_origin":"https://mgmt.cloud.example"}`
	finding := store.DiscoveryFinding{Kind: orchestrator.AttackPathFindingKind, Metadata: []byte(raw)}
	got := string(nhiInventoryFindingMetadata(finding))
	for _, leak := range []string{"credential_refused_origin", "mgmt.cloud.example", "abc-123"} {
		if strings.Contains(got, leak) {
			t.Fatalf("inventory metadata leaks %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "10.0.0.1") {
		t.Fatalf("inventory metadata lost the address: %s", got)
	}
	other := store.DiscoveryFinding{Kind: "cloud-credential", Metadata: []byte(`{"reason":"keep"}`)}
	if got := string(nhiInventoryFindingMetadata(other)); !strings.Contains(got, "keep") {
		t.Fatalf("other finding kinds must be untouched: %s", got)
	}
}
