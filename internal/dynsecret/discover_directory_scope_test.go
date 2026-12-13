// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

type domainScopeFixture struct {
	requests []*ldap.SearchRequest
	reply    *ldap.SearchResult
}

func (f *domainScopeFixture) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.requests = append(f.requests, req)
	return f.reply, nil
}

func TestDirectoryDiscoveryRequiresDomainScope(t *testing.T) {
	for _, tc := range []struct {
		name       string
		explicitAD bool
	}{
		{"LDAP", false},
		{"ActiveDirectory", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &LDAPBackend{usersDN: "CN=Users,DC=lab,DC=test", activeDirectory: tc.explicitAD}
			fixture := &domainScopeFixture{reply: &ldap.SearchResult{}}
			if _, err := backend.discoverDirectoryAccounts(context.Background(), fixture); err != nil {
				t.Fatal(err)
			}
			if len(fixture.requests) == 0 {
				t.Fatal("expected a directory request")
			}
			for _, request := range fixture.requests {
				control, ok := ldap.FindControl(request.Controls, "1.2.840.113556.1.4.1339").(*ldap.ControlString)
				if !ok || !control.Criticality || control.ControlValue != "" {
					t.Fatal("directory request must require a single naming context")
				}
			}
			for _, reply := range []*ldap.SearchResult{nil, {Referrals: []string{"ldaps://other.invalid"}}} {
				bad := &domainScopeFixture{reply: reply}
				accounts, err := backend.discoverDirectoryAccounts(context.Background(), bad)
				if err == nil || len(accounts) != 0 || len(bad.requests) != 1 {
					t.Fatal("a missing or referred response must stop discovery without publishing a partial result")
				}
			}
		})
	}
}
