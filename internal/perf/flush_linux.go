// SPDX-License-Identifier: BUSL-1.1

package perf

import "syscall"

// flushSetupWrites writes to the disk what the setup left in memory: the programs it built
// and a new database. Linux does that by itself 30 seconds later and all at once, which put
// a second of waiting for the disk into a measured window that had caused none of it.
func flushSetupWrites() { syscall.Sync() }
