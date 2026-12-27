// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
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

func TestPaidAddressesOfALicensedFeatureStayNotFound(t *testing.T) {
	served := api.New(nil, nil, nil, api.WithLicense(signedLicenseManager(t, license.TierEnterprise, 24*time.Hour)))
	for _, path := range []string{"/api/v1/misuse/findings", "/scim/v2/Users", "/auth/saml/login"} {
		if code, body := answerTo(served, http.MethodGet, path); code != http.StatusNotFound {
			t.Errorf("Enterprise GET %s = %d %s, want 404: nothing is attached here", path, code, body)
		}
	}
	if code, body := answerTo(served, http.MethodGet, "/provider/v1/tenants"); code != http.StatusForbidden || !strings.Contains(body, "Provider license") {
		t.Errorf("Enterprise GET /provider/v1/tenants = %d %s, want the Provider refusal", code, body)
	}
}
