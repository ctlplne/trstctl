// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package server

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// PostgreSQL owns its normal writer lock. This additional lease coordinates
// the complete startup-to-stop interval with offline snapshots, including
// the gaps before postmaster.pid exists and after it is removed.
func lockBundledDirectory(dir string, snapshot bool) (*os.File, error) {
	mode := unix.LOCK_SH
	if snapshot {
		mode = unix.LOCK_EX
	} else if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	f, err := parent.OpenFile(filepath.Base(dir), os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("bundled postgres: stop the service and wait for any offline backup to finish: %w", err)
	}
	return f, nil
}
