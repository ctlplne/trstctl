// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostPressureIsTheDifferenceOfTheCounters(t *testing.T) {
	root := t.TempDir()
	write := func(stat, cpu, io string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, "pressure"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{"stat": stat, "pressure/cpu": cpu, "pressure/io": io} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("cpu  100 0 50 1000 7 1 2 3 0 0\ncpu0 1 2 3\n", "some avg10=0.00 avg60=0.00 avg300=0.00 total=1000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=9\n", "some avg10=0.00 avg60=0.00 avg300=0.00 total=5000\n")
	before, ok := readHostCounters(root)
	if !ok {
		t.Fatal("the counters were not read")
	}
	write("cpu  130 0 60 1100 9 1 3 43 0 0\n", "some avg10=0.00 avg60=0.00 avg300=0.00 total=251000\n", "some avg10=0.00 avg60=0.00 avg300=0.00 total=9000\n")
	got := hostPressureSince(root, before, ok)
	if got == nil || got.BusyMS != 410 || got.StolenMS != 400 || got.WaitedForCPUMS != 250 || got.WaitedForDiskMS != 4 {
		t.Fatalf("host pressure = %+v; want 410 ms busy, 400 ms stolen, 250 ms and 4 ms waited", got)
	}
	if missing := hostPressureSince(t.TempDir(), before, ok); missing != nil {
		t.Fatalf("a machine without these counters reports %+v; want nothing", missing)
	}
}
