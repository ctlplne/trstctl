// SPDX-License-Identifier: BUSL-1.1

package verify

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation/carriage"
	"trstctl.com/trstctl/internal/crypto"
)

// TestC0057WindowedWorkloadDocIsAccepted proves the windowed encoder emits nbf/exp that
// the verifier accepts inside the window and refuses after it, and that a bad window is
// refused at encode time.
func TestC0057WindowedWorkloadDocIsAccepted(t *testing.T) {
	tools := []string{"read-object"}
	repr := buildRepr(t, "approved-prompt", tools)
	class, op := "reader", "read-object"
	action := Action{Operation: op, Tool: "read-object"}
	policy := approvePolicy(repr, class, op, tools)
	bv := fullBinding(repr, class, nil)

	doc, err := carriage.EncodeWorkloadDocWindow(bv, "spiffe://agent", "aud", "iss", testNow-60, testNow+60)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	sig, err := crypto.SignMessage(issuer, doc)
	if err != nil {
		t.Fatal(err)
	}
	cred := Credential{Form: FormWorkloadIdentity, Bytes: doc, Signature: sig}
	root := TrustRoot{IssuerPublicDER: issuer.Public().DER}
	if _, verr := Verify(cred, root, policy, action, FixedClock(unixToTime(testNow))); verr != nil {
		t.Fatalf("in-window credential refused: %v", verr)
	}
	if _, verr := Verify(cred, root, policy, action, FixedClock(unixToTime(testNow+120))); !errors.Is(verr, ErrCredentialExpired) {
		t.Fatalf("expired credential error = %v, want ErrCredentialExpired", verr)
	}
	for _, w := range [][2]int64{{0, 0}, {10, 5}, {-1, 5}} {
		if _, err := carriage.EncodeWorkloadDocWindow(bv, "", "", "", w[0], w[1]); !errors.Is(err, carriage.ErrInvalidWindow) {
			t.Fatalf("window %v error = %v, want ErrInvalidWindow", w, err)
		}
	}
}
