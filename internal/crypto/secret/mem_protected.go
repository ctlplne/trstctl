// SPDX-License-Identifier: BUSL-1.1
package secret

import (
	"errors"
	"syscall"
)

// ErrProtectedMemory means the platform could not guarantee off-heap,
// non-swappable plaintext and core-dump exclusion for rewrap verification.
var ErrProtectedMemory = errors.New("secret: protected memory unavailable")

// mlockLimitHint names the likely cause when locking key memory fails for lack
// of room: the process's locked-memory limit, not the data being read. A
// replica on a busy host failed decoding a stored event this way, and the
// message blamed the event.
func mlockLimitHint(err error) string {
	if errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EPERM) {
		return " (the process's locked-memory limit is exhausted: raise it, for example ulimit -l or LimitMEMLOCK under systemd, or run fewer processes that lock key memory on this host)"
	}
	return ""
}
