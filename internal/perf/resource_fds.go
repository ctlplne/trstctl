// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcessOpenFDCount observes numeric file descriptors for one process. Linux
// uses procfs without a subprocess. Other hosts use the existing bounded lsof
// command; cwd, executable text, mappings and fileports are not descriptors.
// An unavailable or incomplete observation returns zero and an error, never an
// estimate. A readable, empty procfs directory is an observed zero.
func ProcessOpenFDCount(pid int) (int, error) {
	return readProcessOpenFDCount(pid, os.ReadDir, commandOutput)
}

func readProcessOpenFDCount(pid int, readDir func(string) ([]os.DirEntry, error), output func(string, ...string) ([]byte, error)) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("file descriptor observation: pid must be positive")
	}
	if entries, err := readDir(filepath.Join("/proc", strconv.Itoa(pid), "fd")); err == nil {
		return len(entries), nil
	}
	// Select only the requested PID and machine-readable PID/descriptor fields.
	// Do not use -d fd: older macOS lsof versions return empty success for it.
	out, err := output("lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-Fpf")
	if err != nil {
		return 0, fmt.Errorf("read file descriptors for pid %d: %w", pid, err)
	}
	return parseOpenFDFields(pid, out)
}

func parseOpenFDFields(pid int, output []byte) (int, error) {
	expectedPID := strconv.Itoa(pid)
	seenPID := false
	descriptors := make(map[uint64]struct{})
	for _, field := range strings.Split(string(output), "\n") {
		if field == "" {
			continue
		}
		switch field[0] {
		case 'p':
			if seenPID || field[1:] != expectedPID {
				return 0, fmt.Errorf("file descriptor observation for pid %d: unexpected process field %q", pid, field)
			}
			seenPID = true
		case 'f':
			// err reports failed FD information; NOFD reports an unreadable
			// Linux descriptor directory. Neither is a benign pseudo reference.
			if !seenPID || len(field) == 1 || field == "ferr" || field == "fNOFD" {
				return 0, fmt.Errorf("file descriptor observation for pid %d: incomplete descriptor field %q", pid, field)
			}
			// In field output access mode is a separate field. Only an entirely
			// numeric f value denotes a real descriptor, including descriptor zero.
			if descriptor, err := strconv.ParseUint(field[1:], 10, 64); err == nil {
				descriptors[descriptor] = struct{}{}
			} else if field[1] == '-' || field[1] == '+' || (field[1] >= '0' && field[1] <= '9') {
				return 0, fmt.Errorf("file descriptor observation for pid %d: invalid numeric field %q", pid, field)
			}
		default:
			return 0, fmt.Errorf("file descriptor observation for pid %d: unexpected field %q", pid, field)
		}
	}
	if !seenPID || len(descriptors) == 0 {
		return 0, fmt.Errorf("file descriptor observation for pid %d: no numeric descriptors returned", pid)
	}
	return len(descriptors), nil
}

func openFDCount() int {
	count, _ := ProcessOpenFDCount(os.Getpid())
	return count // Zero preserves a missing observation in informational reports.
}
