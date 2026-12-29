// SPDX-License-Identifier: BUSL-1.1

package policy

import "testing"

// An earlier rule that is restored is the recorded one byte for byte, final newline included.
func TestPreparedModuleKeepsItsBytes(t *testing.T) {
	live, err := NewLive(Config{})
	if err != nil {
		t.Fatal(err)
	}
	boot, info := live.BootModule()
	_, again, module, err := live.PrepareModule(boot)
	if err != nil || module != boot || again != info {
		t.Fatalf("restoring the boot rule changes it: %v, %q != %q", err, module, boot)
	}
}
