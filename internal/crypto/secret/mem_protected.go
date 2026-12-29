// SPDX-License-Identifier: BUSL-1.1
package secret

import (
	"errors"
	"fmt"
	"syscall"
)

// ErrProtectedMemory means the platform could not guarantee off-heap,
// non-swappable plaintext and core-dump exclusion for rewrap verification.
var ErrProtectedMemory = errors.New("secret: protected memory unavailable")

// ErrLockedMemoryLimit names the likely cause when locking key memory fails
// for lack of room: the process's locked-memory limit, not the data being
// read. A replica on a busy host failed decoding a stored event this way, and
// the message blamed the event.
var ErrLockedMemoryLimit = errors.New("the process's locked-memory limit is exhausted: raise it, for example ulimit -l or LimitMEMLOCK under systemd, or run fewer processes that lock key memory on this host")

// lockFailure adds ErrLockedMemoryLimit to an mlock failure that means the
// limit was reached.
func lockFailure(err error) error {
	if errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("%w (%w)", err, ErrLockedMemoryLimit)
	}
	return err
}
