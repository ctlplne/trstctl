// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// N0144: a host whose sign-in sources the administrator cannot read is a
// failed run named not_readable, never a successful run with no sign-ins.
func TestN0144PAMSignInNotReadableIsAFailureClass(t *testing.T) {
	err := fmt.Errorf("read sign-ins: %w", crypto.ErrSignInNotReadable)
	if got := pamSignInFailure(err); got != "not_readable" {
		t.Fatalf("pamSignInFailure = %q, want not_readable", got)
	}
}
