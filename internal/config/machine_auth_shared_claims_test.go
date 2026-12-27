// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// On a shared issuer a bound counts only when other customers cannot carry it.
func TestClaimsThatOtherCustomersCarryAreNoBound(t *testing.T) {
	const google, github = "https://accounts.google.com", "https://token.actions.githubusercontent.com"
	const microsoft = "https://login.microsoftonline.com/common/v2.0"
	const app = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
	for _, tc := range []struct {
		issuer, claim, pattern string
		bounded                bool
	}{
		{google, "email", "*-compute@developer.gserviceaccount.com", false},
		{google, "email", "*@gmail.com", false},
		{google, "email", "*@GoogleMail.com", false},
		{google, "email", "*@appspot.gserviceaccount.com", false},
		{google, "email", "*@cloudservices.gserviceaccount.com", false},
		{google, "email", "123-compute@developer.gserviceaccount.com", true},
		{google, "email", "someone@gmail.com", true},
		{google, "email", "*@acme.iam.gserviceaccount.com", true},
		{google, "email", "*@acme.example", true},
		{google, "azp", "1234-web.apps.googleusercontent.com", false},
		{github, "job_workflow_ref", "acme/workflows/.github/workflows/deploy.yml@refs/heads/main", false},
		{github, "sub", "job_workflow_ref:acme/*", false},
		{github, "repository_owner", "acme", true},
		{microsoft, "appid", app, false},
		{microsoft, "azp", app, false},
		{microsoft, "tid", "72f988bf-86f1-41af-91ab-2d7cd011db47", true},
		{microsoft, "oid", "0f8fad5b-d9cb-469f-a165-70867728950e", true},
	} {
		method := MachineAuthMethod{Name: "oidc", Issuer: tc.issuer, Audience: "trstctl", BoundClaims: map[string][]string{tc.claim: {tc.pattern}}}
		if got := method.Bounded(); got != tc.bounded {
			t.Errorf("%s %q on %s: bounded = %v, want %v", tc.claim, tc.pattern, tc.issuer, got, tc.bounded)
		}
	}
	// Beside a claim that names the caller, the shared one only narrows.
	beside := MachineAuthMethod{Name: "oidc", Issuer: github, Audience: "trstctl", BoundClaims: map[string][]string{
		"repository_owner": {"acme"}, "job_workflow_ref": {"other/workflows/*"}}}
	if !beside.Bounded() {
		t.Error("a method bounded by its owner stops counting beside job_workflow_ref")
	}
}
