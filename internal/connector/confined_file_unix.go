// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package connector

import (
	"errors"
	"os"
	"syscall"
)

// linkCount is the number of names of an open file.
func linkCount(file *os.File) (uint64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("connector: the file system does not say how many names a file has")
	}
	return uint64(stat.Nlink), nil // #nosec G115 -- the link count is never negative (CWE-190)
}

func allowOwnerWrite(_ *os.Root, _ string, file *os.File) error { return file.Chmod(0o600) }
