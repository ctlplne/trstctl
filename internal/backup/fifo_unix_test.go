// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package backup

import "syscall"

func makeTestFIFO(path string) error { return syscall.Mkfifo(path, 0o600) }
