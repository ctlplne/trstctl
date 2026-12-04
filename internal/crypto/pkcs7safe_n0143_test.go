// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"errors"
	"strings"
	"testing"
)

// N0143: a recovered CMS decoder panic returns the sentinel alone, with no
// stack trace that would travel into problem details and audit events.
func TestN0143PKCS7PanicCarriesNoStack(t *testing.T) {
	_, err := safeParsePKCS7([]byte{0x30, 0x84})
	if !errors.Is(err, errPKCS7Panic) {
		t.Fatalf("err = %v, want the panic sentinel", err)
	}
	for _, leak := range []string{"goroutine", ".go:", "runtime/debug", "\n"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("the error leaks %q: %q", leak, err.Error())
		}
	}
}
