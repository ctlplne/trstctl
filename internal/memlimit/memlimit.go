// SPDX-License-Identifier: BUSL-1.1

// Package memlimit keeps a process inside the memory its container may use. The
// Go runtime sizes its heap without looking at that limit, so a start-up that
// replays a long history could let garbage pile up until the kernel stopped the
// process, with nothing in its log to say why.
package memlimit

import (
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// Apply tells the runtime to collect garbage harder before the process reaches
// nine tenths of its container's memory limit. It returns that threshold, or
// zero when there is no limit or the operator set GOMEMLIMIT.
func Apply() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	limit := containerLimit("/")
	if limit <= 0 {
		return 0
	}
	threshold := limit / 10 * 9
	debug.SetMemoryLimit(threshold)
	return threshold
}

// containerLimit is the smallest memory limit of the control groups this process
// belongs to, or zero for none. root is the file system's root.
func containerLimit(root string) int64 {
	groups, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup")) // #nosec G304 -- a fixed kernel file below the file system root (CWE-22)
	if err != nil {
		return 0
	}
	smallest := int64(math.MaxInt64)
	for _, line := range strings.Split(string(groups), "\n") {
		// hierarchy-ID:controllers:path; version 2 has one line, "0::/path".
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		mount, file := "sys/fs/cgroup", "memory.max"
		if fields[1] != "" {
			if !strings.Contains(","+fields[1]+",", ",memory,") {
				continue
			}
			mount, file = "sys/fs/cgroup/memory", "memory.limit_in_bytes"
		}
		// A limit on a parent holds too. Inside a container the path can name a
		// group that is not mounted there; the mount's own root then has the limit.
		for group := path.Clean("/" + fields[2]); ; group = path.Dir(group) {
			raw, err := os.ReadFile(filepath.Join(root, mount, group, file)) // #nosec G304 -- below the kernel's control-group file system (CWE-22)
			if err == nil {
				if limit, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil && limit > 0 {
					smallest = min(smallest, limit)
				}
			}
			if group == "/" {
				break
			}
		}
	}
	// Version 1 writes "no limit" as a number close to the largest one.
	if smallest > math.MaxInt64/2 {
		return 0
	}
	return smallest
}
