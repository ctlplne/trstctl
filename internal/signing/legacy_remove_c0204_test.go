// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

// TestC0204ReadOnlyLegacySecretIsNotAStartError: a legacy key mounted from a
// Secret cannot be removed; that must not stop the signer, other errors still do.
func TestC0204ReadOnlyLegacySecretIsNotAStartError(t *testing.T) {
	for _, err := range []error{&os.PathError{Op: "remove", Err: syscall.EROFS}, &os.PathError{Op: "remove", Err: syscall.EBUSY}} {
		if !legacyRemoveBenign(err) {
			t.Errorf("%v should be tolerated", err)
		}
	}
	if legacyRemoveBenign(errors.New("boom")) || legacyRemoveBenign(&os.PathError{Op: "remove", Err: syscall.EACCES}) {
		t.Error("an unrelated remove failure was tolerated")
	}
}
