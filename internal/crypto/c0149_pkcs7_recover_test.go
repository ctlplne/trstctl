// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"errors"
	"testing"
)

// C0149/C0478: a panic inside the CMS verify, decrypt or encrypt path becomes
// the bounded sentinel instead of unwinding the caller's worker.
func TestC0149C0478PKCS7VerifyDecryptEncryptRecoverPanics(t *testing.T) {
	if err := safeVerifyPKCS7(nil); !errors.Is(err, errPKCS7Panic) {
		t.Fatalf("verify: want sentinel, got %v", err)
	}
	if _, err := safeDecryptPKCS7(nil, nil, nil); !errors.Is(err, errPKCS7Panic) {
		t.Fatalf("decrypt: want sentinel, got %v", err)
	}
	if _, err := safeEncryptPKCS7([]byte("x"), []*x509.Certificate{nil}); !errors.Is(err, errPKCS7Panic) {
		t.Fatalf("encrypt: want sentinel, got %v", err)
	}
}
