// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package connector

import (
	"os"
	"syscall"
)

// linkCount is the number of names of an open file.
func linkCount(file *os.File) (uint64, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return 0, err
	}
	return uint64(info.NumberOfLinks), nil
}

// Windows cannot change permissions through an open file. Changing them by name
// clears the read-only attribute, and the caller opens the looked-at file again.
func allowOwnerWrite(folder *os.Root, name string, _ *os.File) error {
	return folder.Chmod(name, 0o600)
}
