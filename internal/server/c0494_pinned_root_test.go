// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0494: a renewal carries a recorded token attestation only while the root it
// verified to is still pinned.
func TestC0494RecordedTokenRootMustStillBePinned(t *testing.T) {
	der := []byte("pinned-root-der")
	pemRoot := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	other := string(pem.EncodeToMemory(&pem.Block{Type: "CV CERTIFICATE", Bytes: []byte("another-root")}))
	recorded := crypto.SHA256Hex(der)
	if !edgeTokenRootStillPinned([]string{other, pemRoot}, recorded) {
		t.Fatal("a still-pinned root was not found")
	}
	if edgeTokenRootStillPinned([]string{other}, recorded) {
		t.Fatal("a root the segment no longer pins was accepted")
	}
	if edgeTokenRootStillPinned(nil, recorded) {
		t.Fatal("an empty pin set accepted a recorded root")
	}
}
