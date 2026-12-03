// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package main

import "syscall"

// withPrivateUmask runs fn with a 077 umask so every backup artifact the call creates
// is owner-only, whatever mode the library requests (C0466). The previous umask is
// restored afterwards.
func withPrivateUmask(fn func()) {
	previous := syscall.Umask(0o077)
	defer syscall.Umask(previous)
	fn()
}
