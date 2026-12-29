// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"errors"
	"strings"
	"testing"
)

// TestTenantMapperResolvesPerUser is the TENANT-004 unit proof: distinct users
// resolve to distinct tenants (by subject, by tenant claim, by group, by the
// claim-is-tenant mode), and an unmapped user is rejected with ErrNoTenant rather
// than collapsing to one tenant. This is the per-user → tenant mapping that
// replaces the single DefaultTenant.
func TestTenantMapperResolvesPerUser(t *testing.T) {
	const (
		tenantA = "11111111-1111-1111-1111-111111111111"
		tenantB = "22222222-2222-2222-2222-222222222222"
		tenantC = "33333333-3333-3333-3333-333333333333"
	)
	m := TenantMapper{
		Mappings: []TenantMapping{
			{Subject: "alice", TenantID: tenantA, Roles: []string{"admin"}},
			{Claim: "acme-corp", TenantID: tenantB},
			{Group: "platform-eng", TenantID: tenantC, Roles: []string{"operator"}},
		},
		DefaultRoles: []string{"viewer"},
	}

	cases := []struct {
		name       string
		claims     Claims
		wantTenant string
		wantRoles  []string
		wantErr    bool
	}{
		{"subject mapping wins", Claims{Subject: "alice", Tenant: "acme-corp"}, tenantA, []string{"admin"}, false},
		{"tenant-claim mapping", Claims{Subject: "bob", Tenant: "acme-corp"}, tenantB, []string{"viewer"}, false},
		{"group mapping", Claims{Subject: "carol", Groups: []string{"x", "platform-eng"}}, tenantC, []string{"operator"}, false},
		{"unmapped user is rejected (fail closed)", Claims{Subject: "mallory", Tenant: "evil-corp"}, "", nil, true},
		{"no-tenant login rejected", Claims{Subject: "nobody"}, "", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotT, gotR, err := m.ResolveTenant(tc.claims)
			if tc.wantErr {
				if !errors.Is(err, ErrNoTenant) {
					t.Fatalf("err = %v, want ErrNoTenant", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotT != tc.wantTenant {
				t.Errorf("tenant = %q, want %q", gotT, tc.wantTenant)
			}
			if !equalStrings(gotR, tc.wantRoles) {
				t.Errorf("roles = %v, want %v", gotR, tc.wantRoles)
			}
		})
	}
}

// TestTenantMapperClaimIsTenant: in claim-is-tenant mode the tenant-claim value is
// used directly as the tenant id (the IdP stamps the trstctl tenant into the
// token), but an empty claim still fails closed.
func TestTenantMapperClaimIsTenant(t *testing.T) {
	m := TenantMapper{ClaimIsTenant: true, DefaultRoles: []string{"viewer"}}
	const claimed = "7b1f0c7e-2a54-4a0e-9d5c-3f6f2a1b9c10"
	gotT, gotR, err := m.ResolveTenant(Claims{Subject: "u", Tenant: strings.ToUpper(claimed)})
	if err != nil {
		t.Fatalf("claim-is-tenant resolve: %v", err)
	}
	if gotT != claimed || !equalStrings(gotR, []string{"viewer"}) {
		t.Fatalf("got (%q,%v), want (%s,[viewer])", gotT, gotR, claimed)
	}
	// M0032: free text is not a tenant id, and a never-provisioned or
	// unverifiable tenant opens no session.
	if _, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: "tenant-xyz"}); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("a non-UUID tenant claim must fail closed, got %v", err)
	}
	m.TenantKnown = func(id string) (bool, error) { return id == claimed, nil }
	if gotT, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: claimed}); err != nil || gotT != claimed {
		t.Fatalf("a registered tenant claim: (%q, %v)", gotT, err)
	}
	if _, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: "7b1f0c7e-2a54-4a0e-9d5c-3f6f2a1b9c11"}); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("an unregistered tenant claim must fail closed, got %v", err)
	}
	m.TenantKnown = func(string) (bool, error) { return false, errors.New("datastore down") }
	if _, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: claimed}); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("a failed tenant lookup must fail closed, got %v", err)
	}
	m.TenantKnown = nil
	if _, _, err := m.ResolveTenant(Claims{Subject: "u"}); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("empty tenant claim must fail closed, got %v", err)
	}
}

// TestTenantMapperDefaultIsOptIn: the legacy single-tenant default applies ONLY
// when AllowDefault is set; otherwise an unmapped user is rejected. This is the
// multi-tenant fail-closed posture.
func TestTenantMapperDefaultIsOptIn(t *testing.T) {
	withDefault := TenantMapper{DefaultTenant: "t-default", DefaultRoles: []string{"viewer"}, AllowDefault: true}
	if gotT, _, err := withDefault.ResolveTenant(Claims{Subject: "u"}); err != nil || gotT != "t-default" {
		t.Fatalf("opt-in default: got (%q,%v), want (t-default,nil)", gotT, err)
	}
	noDefault := TenantMapper{DefaultTenant: "t-default", AllowDefault: false}
	if _, _, err := noDefault.ResolveTenant(Claims{Subject: "u"}); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("default-off must fail closed, got %v", err)
	}
}

// TestTenantMapperValidate rejects a mapper that could never resolve a tenant or
// has malformed mappings (the misconfiguration guard).
func TestTenantMapperValidate(t *testing.T) {
	if err := (TenantMapper{}).Validate(); err == nil {
		t.Error("empty mapper with no default must be invalid (every login would fail closed)")
	}
	if err := (TenantMapper{Mappings: []TenantMapping{{Subject: "a", Claim: "b", TenantID: "t"}}}).Validate(); err == nil {
		t.Error("a mapping with two match keys must be invalid")
	}
	if err := (TenantMapper{Mappings: []TenantMapping{{Subject: "a"}}}).Validate(); err == nil {
		t.Error("a mapping with no tenant_id must be invalid")
	}
	if err := (TenantMapper{ClaimIsTenant: true}).Validate(); err != nil {
		t.Errorf("claim-is-tenant mode is a valid resolution path: %v", err)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] { // #nosec G602 -- fixed-shape test data; the index is in range by construction (CWE-118)
			return false
		}
	}
	return true
}

// TestM0032ClaimIsTenantRefusesReservedPartitions pins that a tenant claim
// naming an internal partition, in any spelling, never resolves to a tenant.
func TestM0032ClaimIsTenantRefusesReservedPartitions(t *testing.T) {
	m := TenantMapper{ClaimIsTenant: true, DefaultRoles: []string{"viewer"}}
	for _, claim := range []string{
		"00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000002",
		"00000000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000004",
		"00000000000000000000000000000004", "{00000000-0000-0000-0000-000000000004}", " 00000000-0000-0000-0000-000000000003 ",
	} {
		if _, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: claim}); !errors.Is(err, ErrNoTenant) {
			t.Errorf("tenant claim %q resolved: %v", claim, err)
		}
	}
	if gotT, _, err := m.ResolveTenant(Claims{Subject: "u", Tenant: "00000000-0000-0000-0000-000000000001"}); err != nil || gotT != "00000000-0000-0000-0000-000000000001" {
		t.Fatalf("the default tenant was refused: %q %v", gotT, err)
	}
}

// Groups that never arrive look like a person without a mapping. The log has to say which.
func TestTenantMapperSaysThatTheProviderSentNoGroups(t *testing.T) {
	m := TenantMapper{Mappings: []TenantMapping{{Group: "admins", TenantID: "11111111-1111-4111-8111-111111111111"}}}
	if _, _, err := m.ResolveTenant(Claims{Subject: "a"}); err == nil || !strings.Contains(err.Error(), "the identity provider sent none") {
		t.Fatalf("no groups: %v", err)
	}
	if _, _, err := m.ResolveTenant(Claims{Subject: "a", Groups: []string{"others"}}); err == nil || strings.Contains(err.Error(), "sent none") {
		t.Fatalf("another group: %v", err)
	}
}
