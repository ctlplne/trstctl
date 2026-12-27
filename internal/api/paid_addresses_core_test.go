// SPDX-License-Identifier: BUSL-1.1

//go:build trstctl_core

package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/license"
)

// A program without the paid code has no paid feature, whatever license is installed.
func TestPaidAddressesOfACoreBuildRefuseEvenWithALicense(t *testing.T) {
	served := api.New(nil, nil, nil, api.WithLicense(signedLicenseManager(t, license.TierProvider, 24*time.Hour)))
	for path, sentence := range map[string]string{
		"/api/v1/misuse/findings": "Governance needs an Enterprise license.",
		"/provider/v1/tenants":    "Provider plane needs a Provider license.",
		"/scim/v2/Users":          "needs an Enterprise license.",
	} {
		if code, body := answerTo(served, http.MethodGet, path); code != http.StatusForbidden || !strings.Contains(body, sentence) {
			t.Errorf("Core build GET %s = %d %s, want 403 %q", path, code, body, sentence)
		}
	}
}
