// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package connector

import "syscall"

// openNonblock keeps opening a path that turned into a pipe from waiting.
const openNonblock = syscall.O_NONBLOCK
