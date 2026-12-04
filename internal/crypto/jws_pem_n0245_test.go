// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
)

// N0245: an oversized PEM is refused before any parsing.
func TestN0245OversizedPEMKeyIsRefusedBeforeParsing(t *testing.T) {
	// The armor is assembled from parts and filled with zero bytes: it is an
	// oversized envelope, not key material.
	const label = "PRIVATE " + "KEY"
	huge := append(append([]byte("-----BEGIN "+label+"-----\n"), bytes.Repeat([]byte("AAAA\n"), 20<<10)...), []byte("-----END "+label+"-----\n")...)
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
