// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
)

// N0245: an oversized PEM is refused before any parsing.
func TestN0245OversizedPEMKeyIsRefusedBeforeParsing(t *testing.T) {
	huge := append(append([]byte("-----BEGIN PRIVATE KEY-----\n"), bytes.Repeat([]byte("AAAA\n"), 20<<10)...), []byte("-----END PRIVATE KEY-----\n")...)
	if block, _ := decodeBoundedPEMKey(huge); block != nil {
		t.Fatal("an oversized PEM was decoded")
	}
	if _, err := SignJWTWithPEMKeyBytes(huge, "k", map[string]any{}); err == nil {
		t.Fatal("an oversized key signed")
	}
	if err := WithPEMKeySigner(huge, func(DigestSigner) error { return nil }); err == nil {
		t.Fatal("an oversized key was used")
	}
}
