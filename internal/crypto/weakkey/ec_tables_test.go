// SPDX-License-Identifier: BUSL-1.1

package weakkey

import (
	"runtime"
	"testing"
)

// Building the tables once held every baby step of a curve at the same time.
// That took more memory than the chart gives a signer, which then never started.
func TestTablesAreBuiltInLittleMemory(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, name := range []string{"P-256", "P-521"} {
		for _, shared := range ecCurves {
			if shared.name == name {
				fresh := &ecCurve{name: shared.name, params: shared.params}
				fresh.table()
				if len(fresh.giant) != giantSteps || len(fresh.baby) == 0 {
					t.Fatalf("%s: incomplete tables", name)
				}
			}
		}
	}
	runtime.ReadMemStats(&after)
	// About 8 MiB, or 210 under the race detector, which empties the pools of
	// math/big. Building them point by point took 700.
	if allocated := (after.TotalAlloc - before.TotalAlloc) >> 20; allocated > 300 {
		t.Errorf("two curves' tables allocated %d MiB in all, want at most 300", allocated)
	}
}
