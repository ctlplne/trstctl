// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// HostPressure is what the machine did during one window, beside what the server did in it. A
// window in which the hypervisor took the processors away, or in which work that was ready waited
// for a processor or the disk, is slow in every part at once. It is recorded for the reader of a
// failed gate; no threshold reads it. Only Linux reports it.
type HostPressure struct {
	ElapsedMS float64 `json:"elapsed_ms"`
	// Over all processors: time spent working, and time that the hypervisor gave to others.
	BusyMS   float64 `json:"cpu_busy_ms"`
	StolenMS float64 `json:"cpu_stolen_ms"`
	// Time in which at least one task that was ready waited for a processor, or for the disk.
	WaitedForCPUMS  float64 `json:"waited_for_cpu_ms"`
	WaitedForDiskMS float64 `json:"waited_for_disk_ms"`
}

type hostCounters struct {
	at                        time.Time
	busy, stolen, cpu, diskMS float64
}

const procRoot = "/proc"

// clockTickMS is the unit of /proc/stat on every Linux that this repository builds for.
const clockTickMS = 10

// readHostCounters reads the machine's counters under root, normally /proc.
func readHostCounters(root string) (hostCounters, bool) {
	out := hostCounters{at: time.Now()}
	raw, err := os.ReadFile(filepath.Join(root, "stat")) // #nosec G304 -- a fixed file of the proc file system, or a test's copy (CWE-22)
	if err != nil {
		return out, false
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return out, false
	}
	// cpu user nice system idle iowait irq softirq steal
	for i, field := range fields[1:9] {
		ticks, err := strconv.ParseFloat(field, 64)
		if err != nil {
			return out, false
		}
		switch i {
		case 3, 4:
		case 7:
			out.stolen = ticks * clockTickMS
		default:
			out.busy += ticks * clockTickMS
		}
	}
	out.cpu = pressureTotalMS(filepath.Join(root, "pressure", "cpu"))
	out.diskMS = pressureTotalMS(filepath.Join(root, "pressure", "io"))
	return out, true
}

// pressureTotalMS reads "some … total=<microseconds>", or 0 where the kernel does not keep it.
func pressureTotalMS(path string) float64 {
	raw, err := os.ReadFile(path) // #nosec G304 -- a fixed file of the proc file system, or a test's copy (CWE-22)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		_, total, found := strings.Cut(line, "total=")
		if !found {
			return 0
		}
		microseconds, err := strconv.ParseFloat(strings.TrimSpace(total), 64)
		if err != nil {
			return 0
		}
		return microseconds / 1000
	}
	return 0
}

// hostPressureSince returns what the machine did since before, or nil where nothing reports it.
func hostPressureSince(root string, before hostCounters, ok bool) *HostPressure {
	after, readable := readHostCounters(root)
	if !ok || !readable {
		return nil
	}
	return &HostPressure{
		ElapsedMS: float64(after.at.Sub(before.at).Microseconds()) / 1000,
		BusyMS:    after.busy - before.busy, StolenMS: after.stolen - before.stolen,
		WaitedForCPUMS: after.cpu - before.cpu, WaitedForDiskMS: after.diskMS - before.diskMS,
	}
}
