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

// TestC0066AllowedNamespacesValidated proves a k8s_sat source accepts only
// Kubernetes namespace names and that other methods refuse the field.
func TestC0066AllowedNamespacesValidated(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  workloadAttesterTrustSourceRequest
		want []string
		ok   bool
	}{
		{"valid, de-duplicated", workloadAttesterTrustSourceRequest{Method: "k8s_sat", AllowedNamespaces: []string{"prod", " prod ", "team-a"}}, []string{"prod", "team-a"}, true},
		{"unset", workloadAttesterTrustSourceRequest{Method: "k8s_sat"}, nil, true},
		{"upper case", workloadAttesterTrustSourceRequest{Method: "k8s_sat", AllowedNamespaces: []string{"Prod"}}, nil, false},
		{"wildcard", workloadAttesterTrustSourceRequest{Method: "k8s_sat", AllowedNamespaces: []string{"*"}}, nil, false},
		{"wrong method", workloadAttesterTrustSourceRequest{Method: "github_oidc", AllowedNamespaces: []string{"prod"}}, nil, false},
	} {
		got, err := normalizeWorkloadAttesterNamespaces(tc.req)
		if (err == nil) != tc.ok || len(got) != len(tc.want) {
			t.Errorf("%s: got %v err %v, want %v ok=%v", tc.name, got, err, tc.want, tc.ok)
		}
	}
}

// TestM0037MaxAgeSecondsValidated proves max_age_seconds is accepted for the
// cloud document methods within its range and refused elsewhere.
func TestM0037MaxAgeSecondsValidated(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  workloadAttesterTrustSourceRequest
		ok   bool
	}{
		{"unset", workloadAttesterTrustSourceRequest{Method: "aws_iid"}, true},
		{"aws in range", workloadAttesterTrustSourceRequest{Method: "aws_iid", MaxAgeSeconds: 3600}, true},
		{"azure upper bound", workloadAttesterTrustSourceRequest{Method: "azure_imds", MaxAgeSeconds: 365 * 24 * 3600}, true},
		{"too small", workloadAttesterTrustSourceRequest{Method: "aws_iid", MaxAgeSeconds: 59}, false},
		{"too large", workloadAttesterTrustSourceRequest{Method: "aws_iid", MaxAgeSeconds: 365*24*3600 + 1}, false},
		{"negative", workloadAttesterTrustSourceRequest{Method: "azure_imds", MaxAgeSeconds: -1}, false},
		{"wrong method", workloadAttesterTrustSourceRequest{Method: "k8s_sat", MaxAgeSeconds: 3600}, false},
	} {
		if err := validateWorkloadAttesterMaxAge(tc.req); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
