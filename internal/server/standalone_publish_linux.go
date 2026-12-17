// SPDX-License-Identifier: BUSL-1.1

package server

import "golang.org/x/sys/unix"

func publishStandalone(src, dst string) error {
	return unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
}
