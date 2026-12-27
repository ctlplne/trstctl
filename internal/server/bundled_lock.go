// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockBundledDirectory gives the bundled database's directory to one owner: whoever starts the
// database, from before the start until after the stop, or an offline snapshot. PostgreSQL's own
// lock leaves the gaps before postmaster.pid exists and after it is removed, and without an owner
// a second start would take the running database for one that a crash left behind, and stop it.
// The system releases the lock when the owner's process ends. A snapshot never makes the directory.
func lockBundledDirectory(dir string, snapshot bool) (*os.File, error) {
	if !snapshot {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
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
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = errBundledInUse
		}
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return f, nil
}
