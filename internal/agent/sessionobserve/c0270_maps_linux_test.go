// SPDX-License-Identifier: BUSL-1.1

//go:build linux && (amd64 || arm64)

package sessionobserve

import (
	"testing"

	"github.com/cilium/ebpf"
)

// C0270: the per-thread maps load as LRU maps, so a thread that never reaches
// its return probe cannot fill them for good.
func TestC0270PerThreadMapsAreLRU(t *testing.T) {
	spec, err := loadProbeSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"windows", "reads", "writes", "budgets"} {
		if got := spec.Maps[name].Type; got != ebpf.LRUHash {
			t.Errorf("%s map type = %v, want LRUHash", name, got)
		}
	}
}
