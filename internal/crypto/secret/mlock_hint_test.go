// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// A failed lock for lack of room names the locked-memory limit; other errors
// add nothing.
func TestMlockLimitHintNamesTheLockedMemoryLimit(t *testing.T) {
	if hint := mlockLimitHint(syscall.ENOMEM); !strings.Contains(hint, "locked-memory limit") {
		t.Fatalf("ENOMEM hint = %q", hint)
	}
	if hint := mlockLimitHint(errors.New("other")); hint != "" {
		t.Fatalf("an unrelated error got a hint: %q", hint)
	}
}
