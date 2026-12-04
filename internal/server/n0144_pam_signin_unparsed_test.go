// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/pamsignin"
)

// N0144: acceptance lines that could not be parsed are their own failure class.
func TestN0144PAMSignInUnparsedIsAFailureClass(t *testing.T) {
	err := fmt.Errorf("collect: %w", pamsignin.ErrUnparsedLines)
	if got := pamSignInFailure(err); got != "unparsed" {
		t.Fatalf("pamSignInFailure = %q, want unparsed", got)
	}
}
