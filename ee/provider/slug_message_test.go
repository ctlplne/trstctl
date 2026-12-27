// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"net/http"
	"strings"
	"testing"
)

// A short name that cannot exist is answered about the name, not about a missing grant.
func TestProvisionRefusesABadShortNameAsAName(t *testing.T) {
	h := NewHandler(Config{License: providerLicense(t, 5), Authenticator: stubAuth{accept: templateOperatorCredential},
		Delegations: StaticDelegations{}})
	rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "bad-slug", ProvisionRequest{Slug: "Dune Energy!", Name: "Dune"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cannot be a short name") {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
}
