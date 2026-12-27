// SPDX-License-Identifier: BUSL-1.1

package main

import "testing"

// A trust store is read again while the agent runs: a root that was added or removed since
// the start is what somebody has to act on when a CA is compromised.
func TestInventoryRescanCoversTrustStores(t *testing.T) {
	if inventoryRescan(agentOptions{}, nil, nil) != nil {
		t.Fatal("an agent that reads nothing has nothing to read again")
	}
	for name, o := range map[string]agentOptions{
		"certificate folders": {inventoryCertRoots: []string{"/etc/ssl/certs"}},
		"trust stores only":   {inventoryOSTrustRoots: []string{"/etc/ssl/certs"}},
	} {
		if inventoryRescan(o, nil, nil) == nil {
			t.Fatalf("%s are not scanned again", name)
		}
	}
}
