// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/subjectmatch"
)

// principalPrefixForm keeps a principal readable where it is shown and written
// into a SPIFFE ID.
var principalPrefixForm = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// notBounds are claims that every workload of an issuer carries alike, or that
// change with each token, so matching them limits nobody.
var notBounds = []string{"iss", "aud", "exp", "iat", "nbf", "jti"}

// Bounded reports whether the method limits which of its issuer's workloads may
// use it: by subject patterns that are each more than "*", or by a claim whose
// patterns each are.
func (m MachineAuthMethod) Bounded() bool {
	return m.boundBySubject() || m.boundByClaim()
}

func boundsEach(patterns []string) bool {
	return len(patterns) > 0 && !slices.ContainsFunc(patterns, func(p string) bool { return !subjectmatch.Bounds(p) })
}

// boundBySubject holds only when every pattern limits: one of stars alone
// admits everybody, whatever stands beside it.
func (m MachineAuthMethod) boundBySubject() bool { return boundsEach(m.BoundSubjects) }

func (m MachineAuthMethod) boundByClaim() bool {
	for claim, patterns := range m.BoundClaims {
		if !slices.Contains(notBounds, claim) && boundsEach(patterns) {
			return true
		}
	}
	return false
}

// customerParts is how the subjects of a shared issuer begin when they name the
// customer in full, up to the separator that ends the name. A pattern with a *
// before that separator also admits other customers: "repo:acme*" matches
// "repo:acme-evil/...". The layouts are those the platforms document.
var customerParts = map[string]struct {
	form    *regexp.Regexp
	example string
}{
	"GitHub Actions": {regexp.MustCompile(`^(repo:[^/*]+/|repository_owner:[^:*]+:|repository_owner_id:[0-9]+:|repository:[^/*]+/|job_workflow_ref:[^/*]+/)`), "repo:<owner>/"},
	"GitLab.com":     {regexp.MustCompile(`^(project_path:[^/*]+/|project_id:[0-9]+:)`), "project_path:<group>/"},
	"HCP Terraform":  {regexp.MustCompile(`^organization:[^:*]+:`), "organization:<name>:"},
	"Buildkite":      {regexp.MustCompile(`^organization:[^:*]+:`), "organization:<name>:"},
	"CircleCI":       {regexp.MustCompile(`^(org/[^/*]+/|org:[^:*]+:)`), "org/<id>/"},
}

// openSubject returns the first subject pattern that does not write out whose
// workloads it admits, and how such a pattern of the platform begins.
func (m MachineAuthMethod) openSubject(platform string) (pattern, example string) {
	want, known := customerParts[platform]
	if claim := strings.TrimSpace(m.SubjectClaim); !known || (m.Name == "jwt" && claim != "" && claim != "sub") {
		return "", ""
	}
	for _, p := range m.BoundSubjects {
		if strings.Contains(p, "*") && !want.form.MatchString(p) {
			return p, want.example
		}
	}
	return "", ""
}

// SharedIssuer names the platform of an issuer that many customers share, where
// the issuer and audience alone admit other people's workloads, or "".
func SharedIssuer(issuer string) string {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil {
		return ""
	}
	host, path := strings.ToLower(u.Hostname()), strings.Trim(strings.ToLower(u.Path), "/")
	if host == "" {
		host, path = path, ""
	}
	first, _, _ := strings.Cut(path, "/")
	switch host {
	case "token.actions.githubusercontent.com":
		return "GitHub Actions"
	case "gitlab.com":
		return "GitLab.com"
	case "accounts.google.com":
		return "Google"
	case "login.microsoftonline.com", "sts.windows.net":
		// The last one is the tenant of every personal Microsoft account.
		if first == "common" || first == "organizations" || first == "consumers" || first == "9188040d-6c67-4c5b-b112-36a304b66dad" {
			return "a common Microsoft endpoint"
		}
	case "app.terraform.io":
		return "HCP Terraform"
	case "agent.buildkite.com":
		return "Buildkite"
	case "oidc.circleci.com":
		return "CircleCI"
	}
	return ""
}

func validateMachineAuthBounds(i int, name string, m MachineAuthMethod) []error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("secrets.machine_auth[%d]"+format, append([]any{i}, args...)...))
	}
	if name != "oidc" && name != "jwt" {
		if len(m.BoundSubjects) > 0 || len(m.BoundClaims) > 0 {
			fail(".bound_subjects and bound_claims are supported only for oidc or jwt")
		}
		return errs
	}
	if prefix := strings.TrimSpace(m.PrincipalPrefix); prefix != "" && !principalPrefixForm.MatchString(prefix) {
		fail(".principal_prefix may hold only letters, digits, dots, underscores, colons and dashes, at most 64")
	}
	if slices.Contains(m.BoundSubjects, "") {
		fail(".bound_subjects must not hold an empty pattern")
	}
	for claim, patterns := range m.BoundClaims {
		if strings.TrimSpace(claim) == "" || len(patterns) == 0 || slices.Contains(patterns, "") {
			fail(".bound_claims needs a claim name and at least one value or pattern for each claim")
		}
	}
	platform := SharedIssuer(m.Issuer)
	switch pattern, example := m.openSubject(platform); {
	case platform == "":
	case !m.Bounded():
		fail(" trusts %s, which many customers share: set bound_subjects (for example \"repo:your-org/your-repo:*\") or bound_claims to name your own workloads", platform)
	case pattern != "" && !m.boundByClaim():
		fail(".bound_subjects %q also admits other customers of %s: write the pattern out up to the end of your own name, as in %q", pattern, platform, example)
	}
	return errs
}

// UnboundedMachineAuth lists the oidc and jwt methods that accept every subject
// of their issuer, for a warning at start and on the system page.
func UnboundedMachineAuth(methods []MachineAuthMethod) []MachineAuthMethod {
	var out []MachineAuthMethod
	for _, m := range methods {
		if name := strings.TrimSpace(m.Name); (name == "oidc" || name == "jwt") && !m.Bounded() {
			out = append(out, m)
		}
	}
	return out
}
