// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestSecretsMachineAuthValidation(t *testing.T) {
	c := Default()
	c.Secrets.MachineAuth = []MachineAuthMethod{
		{
			Name: "kubernetes", TenantClaim: "trstctl.io/tenant",
			Issuer: "https://kubernetes.default.svc", Audience: "trstctl", JWKSJSON: `{"keys":[]}`, Scopes: []string{"secrets:read"},
		},
		{
			Name: "aws-iam", TenantID: "11111111-1111-1111-1111-111111111111",
			AllowedAccounts: []string{"123456789012"}, Scopes: []string{"secrets:read"}, ServerID: "trstctl.example.test",
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid machine_auth config rejected: %v", err)
	}

	badJWT := Default()
	badJWT.Secrets.MachineAuth = []MachineAuthMethod{{Name: "jwt", Audience: "trstctl", JWKSJSON: `{"keys":[]}`}}
	if err := badJWT.Validate(); err == nil || !strings.Contains(err.Error(), "tenant_id or tenant_claim") {
		t.Fatalf("tenantless jwt config error = %v, want tenant binding rejection", err)
	}

	badAWS := Default()
	badAWS.Secrets.MachineAuth = []MachineAuthMethod{{Name: "aws-iam", AllowedAccounts: []string{"123456789012"}}}
	if err := badAWS.Validate(); err == nil || !strings.Contains(err.Error(), "tenant_id is required for aws-iam") {
		t.Fatalf("tenantless aws config error = %v, want tenant_id rejection", err)
	}

	missingServerID := Default()
	missingServerID.Secrets.MachineAuth = []MachineAuthMethod{{
		Name: "aws-iam", TenantID: "11111111-1111-1111-1111-111111111111",
		AllowedAccounts: []string{"123456789012"}, Scopes: []string{"secrets:read"},
	}}
	if err := missingServerID.Validate(); err == nil || !strings.Contains(err.Error(), "server_id is required for aws-iam") {
		t.Fatalf("server-id-less aws config error = %v, want audience binding rejection", err)
	}

	unscoped := Default()
	unscoped.Secrets.MachineAuth = []MachineAuthMethod{{
		Name: "oidc", TenantID: "11111111-1111-1111-1111-111111111111",
		Audience: "trstctl", JWKSJSON: `{"keys":[]}`,
	}}
	if err := unscoped.Validate(); err == nil || !strings.Contains(err.Error(), "scopes or scopes_claim") {
		t.Fatalf("unscoped oidc config error = %v, want explicit authority rejection", err)
	}

	ambiguous := Default()
	ambiguous.Secrets.MachineAuth = []MachineAuthMethod{{
		Name: "jwt", TenantID: "11111111-1111-1111-1111-111111111111",
		Audience: "trstctl", JWKSJSON: `{"keys":[]}`,
		Scopes: []string{"secrets:read"}, ScopesClaim: "permissions",
	}}
	if err := ambiguous.Validate(); err == nil || !strings.Contains(err.Error(), "must not set both scopes and scopes_claim") {
		t.Fatalf("ambiguous jwt authority error = %v, want one scope source: %v", err, err)
	}
}

func TestMachineAuthMethodPrincipalNamespaces(t *testing.T) {
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	kubernetes := MachineAuthMethod{Name: "kubernetes", TenantID: tenantA,
		Issuer: "https://kubernetes.example.test", Audience: "trstctl", JWKSJSON: `{"keys":[]}`, Scopes: []string{"secrets:read"}}
	oidc := MachineAuthMethod{Name: "oidc", TenantID: tenantA,
		Issuer: "https://oidc.example.test", Audience: "trstctl", JWKSJSON: `{"keys":[]}`, Scopes: []string{"secrets:read"}}
	for _, method := range []string{"oidc", "jwt"} {
		candidate := oidc
		candidate.Name = method
		if errs := validateSecretsMachineAuth([]MachineAuthMethod{kubernetes, candidate}); !machineAuthErrorsContain(errs, "principal_prefix") {
			t.Errorf("%s without a principal namespace: %v", method, errs)
		}
		candidate.PrincipalPrefix = "issuer-a:"
		if errs := validateSecretsMachineAuth([]MachineAuthMethod{kubernetes, candidate}); len(errs) != 0 {
			t.Errorf("%s with a principal namespace: %v", method, errs)
		}
		candidate.PrincipalPrefix = ""
		candidate.TenantID = tenantB
		if errs := validateSecretsMachineAuth([]MachineAuthMethod{kubernetes, candidate}); len(errs) != 0 {
			t.Errorf("%s for another tenant: %v", method, errs)
		}
		candidate.TenantID = ""
		candidate.TenantClaim = "trstctl.io/tenant"
		if errs := validateSecretsMachineAuth([]MachineAuthMethod{kubernetes, candidate}); !machineAuthErrorsContain(errs, "principal_prefix") {
			t.Errorf("%s with a tenant claim and no principal namespace: %v", method, errs)
		}
	}
}

func machineAuthErrorsContain(errs []error, part string) bool {
	for _, err := range errs {
		if strings.Contains(err.Error(), part) {
			return true
		}
	}
	return false
}

func TestCR214AWSIAMServerIDIsUniqueAcrossTenants(t *testing.T) {
	const serverID = "trstctl.example.test"
	c := Default()
	c.Secrets.MachineAuth = []MachineAuthMethod{
		{Name: "aws-iam", TenantID: "11111111-1111-1111-1111-111111111111", ServerID: serverID,
			AllowedAccounts: []string{"123456789012"}, Scopes: []string{"secrets:read"}},
		{Name: "aws-iam", TenantID: "22222222-2222-2222-2222-222222222222", ServerID: serverID,
			AllowedAccounts: []string{"123456789012"}, Scopes: []string{"secrets:read"}},
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "server_id must be unique") {
		t.Fatalf("shared AWS server ID across tenants = %v, want replay-boundary rejection", err)
	}
}

// A238-L8: allow_token_reuse is a kubernetes, gcp or azure setting; an oidc or
// jwt token always logs in once, so the setting is refused there.
func TestSecretsMachineAuthAllowTokenReuseIsForPlatformTokensOnly(t *testing.T) {
	for _, name := range []string{"kubernetes", "gcp", "azure"} {
		c := Default()
		method := MachineAuthMethod{
			Name: name, TenantID: "11111111-1111-1111-1111-111111111111", Audience: "trstctl",
			Issuer: "https://issuer.example", JWKSJSON: `{"keys":[]}`, Scopes: []string{"secrets:read"}, AllowTokenReuse: true,
		}
		if name == "gcp" {
			method.AllowedProjects = []string{"project-a"}
		}
		if name == "azure" {
			method.AllowedAzureTenants = []string{"22222222-2222-2222-2222-222222222222"}
		}
		c.Secrets.MachineAuth = []MachineAuthMethod{method}
		if err := c.Validate(); err != nil {
			t.Fatalf("%s with allow_token_reuse rejected: %v", name, err)
		}
	}
	for _, name := range []string{"oidc", "jwt"} {
		c := Default()
		c.Secrets.MachineAuth = []MachineAuthMethod{{
			Name: name, TenantID: "11111111-1111-1111-1111-111111111111", Audience: "trstctl",
			JWKSJSON: `{"keys":[]}`, Scopes: []string{"secrets:read"}, AllowTokenReuse: true,
		}}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "allow_token_reuse is supported only for kubernetes, gcp or azure") {
			t.Fatalf("%s with allow_token_reuse: error = %v, want the platform-token-only refusal", name, err)
		}
	}
}

func TestBuiltinMachineTokenRequiresTenantPinAndExplicitScopes(t *testing.T) {
	c := Default()
	c.Secrets.AuthSecretFile = "/run/secrets/machine-auth"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth_token_tenant_id") || !strings.Contains(err.Error(), "auth_token_scopes") {
		t.Fatalf("unbounded builtin token authority error = %v, want tenant and scope failures", err)
	}

	c.Secrets.AuthTokenTenantID = "11111111-1111-1111-1111-111111111111"
	c.Secrets.AuthTokenScopes = []string{" "}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth_token_scopes[0]") {
		t.Fatalf("blank builtin token scope error = %v, want non-empty permission rejection", err)
	}
	c.Secrets.AuthTokenScopes = []string{"secrets:read", "secrets:read"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate builtin token scope error = %v, want duplicate rejection", err)
	}
	c.Secrets.AuthTokenScopes = []string{"secrets:read"}
	if err := c.Validate(); err != nil {
		t.Fatalf("tenant-pinned, explicitly scoped builtin token config: %v", err)
	}
}

func TestSecretsMachineAuthRejectsOverlappingMethodNames(t *testing.T) {
	method := func(tenantID, tenantClaim, scope string) MachineAuthMethod {
		return MachineAuthMethod{
			Name: "jwt", TenantID: tenantID, TenantClaim: tenantClaim,
			Issuer: "https://issuer.example", Audience: "trstctl", JWKSJSON: `{"keys":[]}`, Scopes: []string{scope},
		}
	}
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	for _, tt := range []struct {
		name    string
		methods []MachineAuthMethod
		wantErr bool
	}{
		{"same fixed tenant", []MachineAuthMethod{method(tenantA, "", "secrets:read"), method(tenantA, "", "secrets:write")}, true},
		{"tenant-wide and fixed tenant", []MachineAuthMethod{method("", "tenant", "secrets:read"), method(tenantA, "", "secrets:write")}, true},
		{"two tenant-wide", []MachineAuthMethod{method("", "tenant", "secrets:read"), method("", "tenant", "secrets:write")}, true},
		{"distinct fixed tenants", []MachineAuthMethod{method(tenantA, "", "secrets:read"), method(tenantB, "", "secrets:write")}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			c.Secrets.MachineAuth = tt.methods
			err := c.Validate()
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "overlaps")) {
				t.Fatalf("overlapping machine-auth name accepted: %v", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("disjoint machine-auth tenants rejected: %v", err)
			}
		})
	}
}
