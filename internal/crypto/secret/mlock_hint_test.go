// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// A failed lock for lack of room names the locked-memory limit; other errors
// pass through unchanged.
func TestLockFailureNamesTheLockedMemoryLimit(t *testing.T) {
	err := lockFailure(syscall.ENOMEM)
	if !errors.Is(err, ErrLockedMemoryLimit) || !errors.Is(err, syscall.ENOMEM) || !strings.Contains(err.Error(), "locked-memory limit") {
		t.Fatalf("ENOMEM = %v", err)
	}
	other := errors.New("other")
	if got := lockFailure(other); got != other {
		t.Fatalf("an unrelated error was changed: %v", got)
	}
}
