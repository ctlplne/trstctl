// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"os"
	"testing"
)

func TestResourceFDCountTracksOwnedOpenFiles(t *testing.T) {
	before := openFDCount()
	for range 32 {
		file, err := os.CreateTemp(t.TempDir(), "fd-counter-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := file.Close(); err != nil {
				t.Errorf("close owned file: %v", err)
			}
		})
	}
	after := openFDCount()
	if before <= 0 || after < before+24 {
		t.Fatalf("counter did not observe 32 still-open owned files: before=%d after=%d", before, after)
	}
}
