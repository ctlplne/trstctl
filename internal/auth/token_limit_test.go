// SPDX-License-Identifier: BUSL-1.1

package auth_test

import (
	"testing"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
)

// A token limited to one authority and one rule holds certs:issue for that pair only. Anything
// whose target names no authority or rule, or another one, is refused, and so are the computed
// admissions that do not look at a target.
func TestLimitedTokenHoldsItsPermissionForOneAuthorityAndRuleOnly(t *testing.T) {
	limited := auth.APIToken{TenantID: "t1", Subject: "cluster", Scopes: []string{"certs:issue"}, AuthorityID: "ca-1", ProfileName: "rule-1"}.Principal()
	if !limited.TokenLimit.IsSet() || limited.TokenLimit.AuthorityID != "ca-1" || limited.TokenLimit.ProfileName != "rule-1" {
		t.Fatalf("the principal does not carry the limit: %+v", limited.TokenLimit)
	}
	for name, c := range map[string]struct {
		perm   authz.Permission
		target authz.Scope
		want   bool
	}{
		"its authority and rule":        {authz.CertsIssue, authz.Scope{TenantID: "t1", Issuer: "ca-1", Profile: "rule-1"}, true},
		"revoking under that pair":      {authz.CertsRevoke, authz.Scope{TenantID: "t1", Issuer: "ca-1", Profile: "rule-1"}, true},
		"another rule":                  {authz.CertsIssue, authz.Scope{TenantID: "t1", Issuer: "ca-1", Profile: "rule-2"}, false},
		"another authority":             {authz.CertsIssue, authz.Scope{TenantID: "t1", Issuer: "ca-2", Profile: "rule-1"}, false},
		"no rule named":                 {authz.CertsIssue, authz.Scope{TenantID: "t1", Issuer: "ca-1"}, false},
		"no authority named":            {authz.CertsIssue, authz.Scope{TenantID: "t1", Profile: "rule-1"}, false},
		"the tenant as a whole":         {authz.CertsIssue, authz.Scope{TenantID: "t1"}, false},
		"another tenant":                {authz.CertsIssue, authz.Scope{TenantID: "t2", Issuer: "ca-1", Profile: "rule-1"}, false},
		"a permission it does not hold": {authz.CertsRead, authz.Scope{TenantID: "t1", Issuer: "ca-1", Profile: "rule-1"}, false},
		"reviewing approvals":           {authz.ApprovalsReview, authz.Scope{TenantID: "t1"}, false},
		"assistant tools":               {authz.MCPTools, authz.Scope{TenantID: "t1"}, false},
		"own secret sessions":           {authz.SecretsSessionSelf, authz.Scope{TenantID: "t1"}, false},
	} {
		if got := limited.Can(c.perm, c.target); got != c.want {
			t.Errorf("%s: Can(%s, %+v) = %v, want %v", name, c.perm, c.target, got, c.want)
		}
	}

	// A token without a limit is unchanged.
	plain := auth.APIToken{TenantID: "t1", Subject: "admin", Scopes: []string{"certs:issue"}}.Principal()
	if plain.TokenLimit.IsSet() || !plain.Can(authz.CertsIssue, authz.Scope{TenantID: "t1"}) || !plain.Can(authz.SecretsSessionSelf, authz.Scope{TenantID: "t1"}) {
		t.Fatal("a token without a limit changed")
	}
}
