// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0066JWTTrustSourcesRequireAudience proves a Kubernetes or GitHub JWT
// trust source cannot be saved without the audience (and, for Kubernetes, the
// issuer) that stops a token minted for another relying party from attesting.
func TestC0066JWTTrustSourcesRequireAudience(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  workloadAttesterTrustSourceRequest
		ok   bool
	}{
		{"k8s without audience", workloadAttesterTrustSourceRequest{Method: "k8s_sat", Issuer: "https://k"}, false},
		{"k8s without issuer", workloadAttesterTrustSourceRequest{Method: "k8s_sat", Audience: "trstctl"}, false},
		{"k8s bound", workloadAttesterTrustSourceRequest{Method: "k8s_sat", Issuer: "https://k", Audience: "trstctl"}, true},
		{"github without audience", workloadAttesterTrustSourceRequest{Method: "github_oidc"}, false},
		{"github bound", workloadAttesterTrustSourceRequest{Method: "github_oidc", Audience: "trstctl"}, true},
		{"tpm unaffected", workloadAttesterTrustSourceRequest{Method: "tpm"}, true},
	} {
		if err := requireWorkloadAttesterAudience(tc.req); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
