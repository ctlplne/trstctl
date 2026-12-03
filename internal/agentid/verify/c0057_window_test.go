// SPDX-License-Identifier: BUSL-1.1

package verify

import (
	"encoding/json"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation/carriage"
	"trstctl.com/trstctl/internal/crypto"
)

// TestC0057WorkloadValidityFailsClosed proves a workload-identity credential with a
// missing, nbf-only, string-typed or fractional-and-expired exp is refused, where it was
// previously accepted as valid forever.
func TestC0057WorkloadValidityFailsClosed(t *testing.T) {
	tools := []string{"read-object"}
	repr := buildRepr(t, "approved-prompt", tools)
	class, op := "reader", "read-object"
	action := Action{Operation: op, Tool: "read-object"}
	clk := FixedClock(unixToTime(testNow))
	policy := approvePolicy(repr, class, op, tools)

	cases := []struct {
		name  string
		claim map[string]string // raw JSON values spliced into the document
		want  error
	}{
		{"no window", nil, ErrNoValidityWindow},
		{"nbf only", map[string]string{"nbf": string(itoa(testNow - 60))}, ErrNoValidityWindow},
		{"string exp", map[string]string{"nbf": string(itoa(testNow - 60)), "exp": `"` + string(itoa(testNow-30)) + `"`}, ErrNoValidityWindow},
		{"fractional expired exp", map[string]string{"exp": string(itoa(testNow-30)) + ".5"}, ErrCredentialExpired},
		{"exponent expired exp", map[string]string{"exp": "1e3"}, ErrCredentialExpired},
		{"fractional live exp", map[string]string{"exp": string(itoa(testNow+60)) + ".5"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, err := carriage.EncodeWorkloadDoc(fullBinding(repr, class, nil), "spiffe://agent", "aud", "iss")
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(base, &m); err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.claim {
				m[k] = json.RawMessage(v)
			}
			doc, err := json.Marshal(m)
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
			_, err = Verify(cred, root, policy, action, clk)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Verify = %v, want accept", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestC0057CallerWindowOnlyNarrows proves a caller-supplied window tightens, never
// widens, the credential's own window.
func TestC0057CallerWindowOnlyNarrows(t *testing.T) {
	got := tighten(Window{NotBefore: 10, NotAfter: 100}, &Window{NotBefore: 20, NotAfter: 200})
	if got != (Window{NotBefore: 20, NotAfter: 100}) {
		t.Fatalf("tighten = %+v", got)
	}
	got = tighten(Window{}, &Window{NotAfter: 50})
	if got.NotAfter != 50 {
		t.Fatalf("tighten with empty own = %+v", got)
	}
}
