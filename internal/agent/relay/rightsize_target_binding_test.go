// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"testing"
)

func TestRightSizeRelayChecksFindingBeforeCredentialRedemption(t *testing.T) {
	intent := RightSizeIntent{
		ID: "operation-1", Action: "right_size", Connector: "least-privilege", Target: "service-1",
		InventoryID: "identity/service-1", OutboxKey: "outbox-1",
		ScopeDelta: json.RawMessage(`{"inventory_id":"identity/service-1","ref":"service-1","remove_scopes":["write"]}`),
	}
	if !validRightSizeIntent(intent) {
		t.Fatal("finding-bound intent was refused")
	}
	intent.Target = "service-2"
	if validRightSizeIntent(intent) {
		t.Fatal("intent with a different finding target was accepted")
	}
	intent.Target = "service-1"
	intent.ScopeDelta = json.RawMessage(`{"inventory_id":"identity/service-2","ref":"service-1","remove_scopes":["write"]}`)
	if validRightSizeIntent(intent) {
		t.Fatal("intent with a different finding inventory was accepted")
	}
}
