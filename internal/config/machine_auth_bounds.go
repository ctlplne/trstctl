// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"maps"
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
// patterns each are. Where many customers share the issuer, only a claim that names
// the customer counts: every other one, such as the branch or the event, is carried by
// other people's workloads too.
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
	platform := SharedIssuer(m.Issuer)
	for claim, patterns := range m.BoundClaims {
		if slices.Contains(notBounds, claim) || !boundsEach(patterns) {
			continue
		}
		if platform == "" || namesCustomer(platform, claim, patterns) {
			return true
		}
	}
	return false
}

// The forms of a claim value that names one customer. A * may stand only after the
// customer's own name is written out in full.
var (
	wholeName   = regexp.MustCompile(`^[^*]+$`)
	firstOfPath = regexp.MustCompile(`^[^/*]+/`)
	// An address of a domain that is one customer's own, or one whole address of a
	// domain that Google gives to everybody or to every project.
	ownEmail     = regexp.MustCompile(`@[^*@]+$`)
	sharedDomain = regexp.MustCompile(`(?i)@(gmail\.com|googlemail\.com|(developer|appspot|cloudservices)\.gserviceaccount\.com)$`)
)

// customerEmail reports whether an email pattern names one customer.
func customerEmail(pattern string) bool {
	return ownEmail.MatchString(pattern) && (!sharedDomain.MatchString(pattern) || !strings.Contains(pattern, "*"))
}

// customerClaims are the claims of each shared issuer that name the customer, or one of
// the customer's own objects, as the platforms document them. A claim that names a public
// thing which anybody may use, such as a reusable workflow (job_workflow_ref) or an OAuth
// client (azp), is not among them: it limits only beside one of these.
var customerClaims = map[string]map[string]func(string) bool{
	"GitHub Actions": {"repository_owner": wholeName.MatchString, "repository_owner_id": wholeName.MatchString,
		"repository": firstOfPath.MatchString, "repository_id": wholeName.MatchString, "workflow_ref": firstOfPath.MatchString,
		"enterprise": wholeName.MatchString, "enterprise_id": wholeName.MatchString},
	"GitLab.com": {"namespace_path": regexp.MustCompile(`^[^*]+(/.*)?$`).MatchString, "namespace_id": wholeName.MatchString,
		"project_path": firstOfPath.MatchString, "project_id": wholeName.MatchString},
	"Google":                      {"email": customerEmail, "hd": wholeName.MatchString},
	"a common Microsoft endpoint": {"tid": wholeName.MatchString, "oid": wholeName.MatchString, "appid": wholeName.MatchString},
	"HCP Terraform": {"terraform_organization_name": wholeName.MatchString, "terraform_organization_id": wholeName.MatchString,
		"terraform_workspace_id": wholeName.MatchString, "terraform_project_id": wholeName.MatchString},
	"Buildkite": {"organization_slug": wholeName.MatchString, "organization_id": wholeName.MatchString, "pipeline_id": wholeName.MatchString},
	"CircleCI":  {"oidc.circleci.com/project-id": wholeName.MatchString},
}

// namesCustomer reports whether every pattern of the claim names the customer. A bound on
// the subject itself follows the rule for subjects.
func namesCustomer(platform, claim string, patterns []string) bool {
	names := customerClaims[platform][claim]
	if claim == "sub" {
		if subject, known := customerParts[platform]; known {
			names = func(p string) bool { return !strings.Contains(p, "*") || subject.form.MatchString(p) }
		} else {
			names = func(p string) bool { return !strings.Contains(p, "*") }
		}
	}
	return names != nil && !slices.ContainsFunc(patterns, func(p string) bool { return !names(p) })
}

// customerParts is how the subjects of a shared issuer begin when they name the
// customer in full, up to the separator that ends the name. A pattern with a *
// before that separator also admits other customers: "repo:acme*" matches
// "repo:acme-evil/...". The layouts are those the platforms document.
var customerParts = map[string]struct {
	form    *regexp.Regexp
	example string
}{
	"GitHub Actions": {regexp.MustCompile(`^(repo:[^/*]+/|repository_owner:[^:*]+:|repository_owner_id:[0-9]+:|repository:[^/*]+/)`), "repo:<owner>/"},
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
		fail(" trusts %s, which many customers share: set bound_subjects (for example \"repo:your-org/your-repo:*\") or bound_claims on a claim that names you (%s) to name your own workloads", platform, claimNames(platform))
	case pattern != "" && !m.boundByClaim():
		fail(".bound_subjects %q also admits other customers of %s: write the pattern out up to the end of your own name, as in %q", pattern, platform, example)
	}
	return errs
}

func claimNames(platform string) string {
	return strings.Join(slices.Sorted(maps.Keys(customerClaims[platform])), ", ")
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
