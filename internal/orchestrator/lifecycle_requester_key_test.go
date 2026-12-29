// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"strings"
	"testing"
)

// A renewal of an identity whose requester holds the key gets the one true answer,
// not the advice to deploy first.
func TestTransitionErrorForARequesterHeldKey(t *testing.T) {
	plain := &TransitionError{IdentityID: "id-1", From: StateIssued, To: StateRenewing}
	if !strings.Contains(plain.Error(), "deploy this one first") {
		t.Fatalf("control: %s", plain)
	}
	held := &TransitionError{IdentityID: "id-1", From: StateIssued, To: StateRenewing, RequesterKey: true}
	for _, want := range []string{"requester holds its private key", "trstctl-cli issuance-requests open -f request.json", "revoke or retire this identity"} {
		if !strings.Contains(held.Error(), want) {
			t.Errorf("%q missing from %s", want, held)
		}
	}
	if strings.Contains(held.Error(), "deploy this one first") || !errors.Is(held, ErrInvalidTransition) {
		t.Errorf("held = %v", held)
	}
	// The flag matters only for a renewal.
	other := &TransitionError{IdentityID: "id-1", From: StateRequested, To: StateDeployed, RequesterKey: true}
	if strings.Contains(other.Error(), "requester holds") {
		t.Errorf("other transition = %s", other)
	}
}
