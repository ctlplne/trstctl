// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"os"
	"syscall"
)

const compareModes = true

func fileOwner(info os.FileInfo) (uid, gid uint32) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Uid, stat.Gid
	}
	return 0, 0
}

func openManagedFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- a path this agent installed under its host profile's roots (CWE-22)
}

func restoreAccess(path string, want managedFile) error {
	handle, err := openManagedFile(path)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	info, err := handle.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	if uid, gid := fileOwner(info); uid != want.UID || gid != want.GID {
		if err := handle.Chown(int(want.UID), int(want.GID)); err != nil {
			return err
		}
	}
	return handle.Chmod(os.FileMode(want.Mode))
}
