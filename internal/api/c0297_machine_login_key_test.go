// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// TestC0297MachineLoginStoredKeyIsNotCallerChosen proves the key a public login
// stores cannot equal a value the caller picks, so it cannot collide with an
// internal receiver key.
func TestC0297MachineLoginStoredKeyIsNotCallerChosen(t *testing.T) {
	const header = "issuance-request-prepare:11111111-1111-4111-8111-111111111111"
	got := machineLoginStoredKey(header)
	if got == header || !strings.HasPrefix(got, "machine-login:") {
		t.Fatalf("stored key %q is caller-controlled", got)
	}
	if got != machineLoginStoredKey(header) {
		t.Fatal("the same header key must map to the same stored key so replay works")
	}
	if got == machineLoginStoredKey(header+"x") {
		t.Fatal("different header keys must not share a stored key")
	}
}
