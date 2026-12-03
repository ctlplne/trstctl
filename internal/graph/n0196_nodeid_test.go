// SPDX-License-Identifier: BUSL-1.1

package graph

import "testing"

// N0196: ':' inside a host, kind or profile must not let two different stores
// share a node ID.
func TestN0196TrustStoreNodeIDIsUnambiguous(t *testing.T) {
	a := trustStoreNodeID("v", "nss", "default")
	b := trustStoreNodeID("v:nss", "default", "")
	if a == b {
		t.Fatalf("distinct stores share the node ID %q", a)
	}
	if got := trustStoreNodeID("host1", "nss", "default"); got != "ts:host1:nss:default" {
		t.Fatalf("plain names changed spelling: %q", got)
	}
	if trustStoreNodeID(`a\`, ":b", "") == trustStoreNodeID("a", `\::b`, "") {
		t.Fatal("backslash escaping is ambiguous")
	}
}
