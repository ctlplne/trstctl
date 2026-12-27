// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/editionseam"
)

// C0065: the operator is told when several browser login methods share one
// subject namespace.
func TestC0065BrowserLoginMethodsNamesEveryEnabledMethod(t *testing.T) {
	cfg := &api.AuthConfig{}
	got := browserLoginMethods(cfg, editionseam.TenantAuthConfig{Ways: []api.SignInWay{{Name: "saml"}, {Name: "ntlm"}}})
	if want := []string{"oidc", "saml", "ntlm"}; !slices.Equal(got, want) {
		t.Fatalf("methods = %v, want %v", got, want)
	}
	if got := browserLoginMethods(nil, editionseam.TenantAuthConfig{}); len(got) != 0 {
		t.Fatalf("no methods configured, got %v", got)
	}
}
