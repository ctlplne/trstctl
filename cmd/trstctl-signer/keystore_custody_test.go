// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
)

// A key store sealed under another key than the configured custody names
// that custody and the way out, instead of a bare seal error.
func TestKeystoreSealedUnderAnotherKeyNamesTheCustody(t *testing.T) {
	keystoreCustody = describeKeystoreCustody("", "pkcs11", "pkcs11:token=hsm;object=signer-kek")
	err := explainKeystoreCustody(fmt.Errorf("decode stored envelope: %w", seal.ErrDecrypt))
	if !errors.Is(err, seal.ErrDecrypt) || !strings.Contains(err.Error(), "pkcs11 key pkcs11:token=hsm;object=signer-kek") || !strings.Contains(err.Error(), "--rewrap-keystore") {
		t.Fatalf("explained = %v", err)
	}
	other := errors.New("permission denied")
	if explainKeystoreCustody(other) != other {
		t.Fatal("an unrelated error was rewritten")
	}
	if got := describeKeystoreCustody("/etc/trstctl/kek/kek.bin", "", ""); got != "the KEK file /etc/trstctl/kek/kek.bin" {
		t.Fatalf("KEK custody = %q", got)
	}
}
