// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

// Missing objects must be rejected before the decoder or the clock runs.
// A native access fault can terminate the runtime before Go can recover.
func TestPKCS7MissingObjects(t *testing.T) {
	original := cmsVerifyNow
	defer func() { cmsVerifyNow = original }()
	cmsVerifyNow = func() time.Time {
		t.Fatal("verification reached the clock with no message")
		return time.Time{}
	}
	if err := safeVerifyWithChain(nil, nil); err != errPKCS7Panic {
		t.Fatalf("missing message returned %v", err)
	}
}

func TestPKCS7MissingDecryptionInputs(t *testing.T) {
	envelope := new(pkcs7.PKCS7)
	if out, err := safeDecryptPKCS7(envelope, nil, struct{}{}); out != nil || err != errPKCS7Panic {
		t.Fatalf("missing certificate returned %d bytes and %v", len(out), err)
	}
	if out, err := safeDecryptPKCS7(envelope, new(x509.Certificate), nil); out != nil || err != errPKCS7Panic {
		t.Fatalf("missing key returned %d bytes and %v", len(out), err)
	}
}

func TestPKCS7MissingRecipient(t *testing.T) {
	recipients := []*x509.Certificate{new(x509.Certificate), nil}
	if out, err := safeEncryptPKCS7(nil, recipients); out != nil || err != errPKCS7Panic {
		t.Fatalf("missing second recipient returned %d bytes and %v", len(out), err)
	}
}

// Use a Go panic to exercise real recovery on every platform. The earlier
// nil-input regression test must also pass without a native memory fault.
func TestPKCS7OperationPanicClearsResult(t *testing.T) {
	for _, name := range []string{"verify", "decrypt", "encrypt"} {
		t.Run(name, func(t *testing.T) {
			var out []byte
			var err error
			func() {
				if name == "verify" {
					defer recoverPKCS7Operation(name, nil, &err)
				} else {
					defer recoverPKCS7Operation(name, &out, &err)
					out = []byte("partial result")
				}
				panic("test operation")
			}()
			if out != nil || err != errPKCS7Panic {
				t.Fatalf("panic returned %d bytes and %v", len(out), err)
			}
		})
	}
}
