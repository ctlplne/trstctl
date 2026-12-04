// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "testing"

func TestM0067OpaqueOutboxHandleCarriesNoCount(t *testing.T) {
	a := OpaqueOutboxHandle("tenant-a", "key-1")
	if a <= 0 {
		t.Fatalf("handle %d must be positive", a)
	}
	if a != OpaqueOutboxHandle("tenant-a", "key-1") {
		t.Fatal("handle must be stable for a row")
	}
	if a == OpaqueOutboxHandle("tenant-b", "key-1") || a == OpaqueOutboxHandle("tenant-a", "key-2") {
		t.Fatal("handle must differ by tenant and key")
	}
	// Consecutive rows must not produce consecutive handles.
	b := OpaqueOutboxHandle("tenant-a", "key-2")
	if d := b - a; d == 1 || d == -1 {
		t.Fatalf("handles look sequential: %d, %d", a, b)
	}
}
