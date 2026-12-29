// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestSharedIssuersNeedABoundSubjectOrClaim(t *testing.T) {
	method := func(issuer string) MachineAuthMethod {
		return MachineAuthMethod{Name: "oidc", TenantID: "11111111-1111-1111-1111-111111111111", Issuer: issuer,
			Audience: "trstctl", JWKSJSON: "{}", Scopes: []string{"secrets:read"}}
	}
	check := func(m MachineAuthMethod) string {
		var text []string
		for _, err := range validateSecretsMachineAuth([]MachineAuthMethod{m}) {
			text = append(text, err.Error())
		}
		return strings.Join(text, "; ")
	}
	for _, issuer := range []string{
		"https://token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com/", "https://gitlab.com",
		"https://accounts.google.com", "accounts.google.com", "https://login.microsoftonline.com/common/v2.0",
		"https://login.microsoftonline.com/organizations/v2.0", "https://app.terraform.io", "https://agent.buildkite.com",
		"https://oidc.circleci.com/org/0f8f6a2e-0000-4000-8000-000000000000",
	} {
		m := method(issuer)
		if got := check(m); !strings.Contains(got, "set bound_subjects") {
			t.Errorf("%s without bounds: %q", issuer, got)
		}
		m.BoundSubjects = []string{"*"}
		if got := check(m); !strings.Contains(got, "set bound_subjects") {
			t.Errorf("%s bounded by * alone: %q", issuer, got)
		}
		m.BoundSubjects = []string{"repo:acme/*", "**"}
		if got := check(m); !strings.Contains(got, "set bound_subjects") {
			t.Errorf("%s with a pattern of stars beside a bound: %q", issuer, got)
		}
		m.BoundSubjects = []string{"repo:acme/deploy"}
		if got := check(m); got != "" {
			t.Errorf("%s with a subject bound: %q", issuer, got)
		}
		m.BoundSubjects, m.BoundClaims = nil, map[string][]string{"aud": {"trstctl"}, "iss": {issuer}}
		if got := check(m); !strings.Contains(got, "set bound_subjects") {
			t.Errorf("%s bounded by the audience and issuer alone: %q", issuer, got)
		}
		m.BoundClaims = map[string][]string{map[string]string{
			"GitHub Actions": "repository_owner", "GitLab.com": "namespace_path", "Google": "hd",
			"a common Microsoft endpoint": "tid", "HCP Terraform": "terraform_organization_name",
			"Buildkite": "organization_slug", "CircleCI": "oidc.circleci.com/project-id",
		}[SharedIssuer(issuer)]: {"acme"}}
		if got := check(m); got != "" {
			t.Errorf("%s with a claim bound: %q", issuer, got)
		}
	}
	// Where the layout of the subject is known, a pattern names the customer in full.
	for issuer, patterns := range map[string]struct{ full, open []string }{
		"https://token.actions.githubusercontent.com": {[]string{"repo:acme/*", "repo:acme@1234/*", "repository_owner:acme:*"}, []string{"repo:*", "repo:acme*", "*:ref:refs/heads/main"}},
		"https://gitlab.com":                          {[]string{"project_path:acme/*"}, []string{"project_path:acme*", "project_path:*"}},
		"https://app.terraform.io":                    {[]string{"organization:acme:*"}, []string{"organization:acme*"}},
		"https://agent.buildkite.com":                 {[]string{"organization:acme:*"}, []string{"organization:*:pipeline:deploy:*"}},
		"https://oidc.circleci.com/org/0f8f6a2e":      {[]string{"org/0f8f6a2e/*", "org:0f8f6a2e:*"}, []string{"org/0f8f*", "org/*"}},
	} {
		m := method(issuer)
		m.BoundSubjects = patterns.full
		if got := check(m); got != "" {
			t.Errorf("%s with %v: %q", issuer, patterns.full, got)
		}
		for _, open := range patterns.open {
			m.BoundSubjects = []string{patterns.full[0], open}
			if got := check(m); !strings.Contains(got, "also admits other customers") {
				t.Errorf("%s with %q: %q", issuer, open, got)
			}
		}
		m.BoundClaims = map[string][]string{map[string]string{
			"https://token.actions.githubusercontent.com": "repository_owner", "https://gitlab.com": "namespace_path",
			"https://app.terraform.io": "terraform_organization_name", "https://agent.buildkite.com": "organization_slug",
			"https://oidc.circleci.com/org/0f8f6a2e": "oidc.circleci.com/project-id",
		}[issuer]: {"acme"}}
		if got := check(m); got != "" {
			t.Errorf("%s with an open subject under a claim bound: %q", issuer, got)
		}
	}
	own := method("https://keycloak.corp.example/realms/ci")
	if got := check(own); got != "" || len(UnboundedMachineAuth([]MachineAuthMethod{own})) != 1 {
		t.Errorf("an own issuer without bounds must start and be warned about: %q", got)
	}
	for prefix, ok := range map[string]bool{"ci:": true, "ci-": true, "team_a.ci:": true, "ci/": false, "ci ": true, "ci{": false, "é:": false} {
		m := own
		m.PrincipalPrefix = prefix
		if got := check(m); (got == "") != ok {
			t.Errorf("principal_prefix %q: %q", prefix, got)
		}
	}
	m := own
	m.BoundClaims = map[string][]string{"ref": {}}
	if got := check(m); !strings.Contains(got, "bound_claims") {
		t.Errorf("an empty claim list: %q", got)
	}
}
