// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"errors"
	"syscall"
)

// processAlive reports whether pid exists (signal 0 delivers nothing).
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// interruptProcess sends SIGINT, PostgreSQL's fast-shutdown request.
func interruptProcess(pid int) error {
	return syscall.Kill(pid, syscall.SIGINT)
}
