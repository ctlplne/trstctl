// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/license"
)

var paidAddressSentences = map[string]string{
	"/api/v1/misuse/findings":         "Governance needs an Enterprise license.",
	"/api/v1/misuse/policy":           "Governance needs an Enterprise license.",
	"/api/v1/provider/usage-evidence": "Metering needs a Provider license.",
	"/provider/v1/tenants":            "Provider plane needs a Provider license.",
	"/scim/v2/Users":                  "Tenant SAML/LDAP/SCIM (Enterprise SSO) needs an Enterprise license.",
	"/auth/saml/login":                "Tenant SAML/LDAP/SCIM (Enterprise SSO) needs an Enterprise license.",
	"/auth/ldap/login":                "Tenant SAML/LDAP/SCIM (Enterprise SSO) needs an Enterprise license.",
}

func TestPaidAddressesSayThatTheyNeedALicense(t *testing.T) {
	served := api.New(nil, nil, nil)
	for path, sentence := range paidAddressSentences {
		if code, body := answerTo(served, http.MethodGet, path); code != http.StatusForbidden || !strings.Contains(body, sentence) {
			t.Errorf("unlicensed GET %s = %d %s, want 403 %q", path, code, body, sentence)
		}
	}
	for _, path := range []string{"/api/v1/no-such-thing", "/provider-x", "/scim/v3/Users", "/auth/samlx"} {
		if code, body := answerTo(served, http.MethodGet, path); code != http.StatusNotFound || strings.Contains(body, "license") {
			t.Errorf("GET %s = %d %s, want a plain not found", path, code, body)
		}
	}
}

// With a license and nothing attached, an address of a program with the paid code is not
// there. A program without that code has no paid feature, whatever license is installed.
func TestPaidAddressesWithALicense(t *testing.T) {
	enterprise := api.New(nil, nil, nil, api.WithLicense(signedLicenseManager(t, license.TierEnterprise, 24*time.Hour)))
	for path, sentence := range paidAddressSentences {
		want := http.StatusNotFound
		if !buildinfo.PaidCode || strings.Contains(sentence, "a Provider license") {
			want = http.StatusForbidden
		}
		code, body := answerTo(enterprise, http.MethodGet, path)
		if code != want || (want == http.StatusForbidden) != strings.Contains(body, sentence) {
			t.Errorf("Enterprise GET %s = %d %s, want %d", path, code, body, want)
		}
	}
	provider := api.New(nil, nil, nil, api.WithLicense(signedLicenseManager(t, license.TierProvider, 24*time.Hour)))
	want := http.StatusNotFound
	if !buildinfo.PaidCode {
		want = http.StatusForbidden
	}
	if code, body := answerTo(provider, http.MethodGet, "/provider/v1/tenants"); code != want {
		t.Errorf("Provider GET /provider/v1/tenants = %d %s, want %d", code, body, want)
	}
}
