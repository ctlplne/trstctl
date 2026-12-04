// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0364WindowsInventoryRouteIsMutation proves the route that queues a
// Windows host inventory job is marked as a mutation, so the read-only MCP
// surface and retained delegated tokens treat it as a write.
func TestC0364WindowsInventoryRouteIsMutation(t *testing.T) {
	found := false
	for _, rt := range New(nil, nil, nil).routes() {
		if rt.opID == "runPAMWindowsLocalAccountInventory" {
			found = true
			if !rt.mutation {
				t.Fatalf("%s is not marked mutation", rt.opID)
			}
		}
	}
	if !found {
		t.Fatal("route not registered")
	}
}
