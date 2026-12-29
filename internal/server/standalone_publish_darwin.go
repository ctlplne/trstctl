// SPDX-License-Identifier: BUSL-1.1

package server

import "golang.org/x/sys/unix"

func publishStandalone(src, dst string) error { return unix.RenamexNp(src, dst, unix.RENAME_EXCL) }
