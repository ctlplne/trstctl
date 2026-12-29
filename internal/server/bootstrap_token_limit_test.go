// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A host command that names an authority and a rule makes a token whose scope is exactly
// certs:issue, so it needs no --scopes of its own; without a limit the default set stays as it was.
func TestHostTokenWithALimitHoldsOnlyCertsIssue(t *testing.T) {
	cfg := config.Default()
	limited, err := prepareBootstrapToken(cfg, TokenCreateOptions{
		TenantID: "11111111-1111-4111-8111-111111111111", AuthorityID: "ca-1", ProfileName: "rule-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(limited.Scopes, []string{"certs:issue"}) || limited.AuthorityID != "ca-1" || limited.ProfileName != "rule-1" {
		t.Fatalf("limited token = scopes %v, authority %q, rule %q", limited.Scopes, limited.AuthorityID, limited.ProfileName)
	}
	plain, err := prepareBootstrapToken(cfg, TokenCreateOptions{TenantID: "11111111-1111-4111-8111-111111111111"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(plain.Scopes, "certs:issue") {
		t.Fatalf("a token without a limit holds certs:issue by default: %v", plain.Scopes)
	}
}
