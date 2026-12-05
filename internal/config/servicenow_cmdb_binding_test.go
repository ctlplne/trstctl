// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestServiceNowCMDBRelayBindingAcceptsSecretReference(t *testing.T) {
	cfg := Default()
	cfg.ITSM.ServiceNow.Bindings = []ServiceNowBinding{{TenantID: "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f", // #nosec G101 -- reference name only; no credential value (CWE-798)
		InstanceURL: "https://cmdb.qa.invalid",
		TokenRef:    "secret://cmdb/qa-token",
		RelayOnly:   true,
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("documented CMDB relay secret reference rejected: %v", err)
	}
}

func TestServiceNowBindingRejectsMalformedSecretReference(t *testing.T) {
	cfg := Default()
	cfg.ITSM.ServiceNow.Bindings = []ServiceNowBinding{{TenantID: "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f",
		InstanceURL: "https://cmdb.qa.invalid",
		TokenRef:    "secret://",
		RelayOnly:   true,
	}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "token_ref") {
		t.Fatalf("malformed secret reference was not rejected: %v", err)
	}
}

func TestServiceNowRelayBindingKeepsControlPlaneEgressClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binding ServiceNowBinding
	}{
		{"secret without relay purpose", ServiceNowBinding{TenantID: "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f", InstanceURL: "https://cmdb.qa.invalid", TokenRef: "secret://cmdb/qa-token"}},                                                                                                         // #nosec G101 -- reference name only; no credential value (CWE-798)
		{"env ref on relay", ServiceNowBinding{TenantID: "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f", InstanceURL: "https://cmdb.qa.invalid", TokenRef: "env:QA_TOKEN", RelayOnly: true}},                                                                                                              // #nosec G101 -- variable name only; no credential value (CWE-798)
		{"relay grants private control-plane egress", ServiceNowBinding{TenantID: "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f", InstanceURL: "https://cmdb.qa.invalid", TokenRef: "secret://cmdb/qa-token", RelayOnly: true, AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}}}, // #nosec G101 -- reference name only; no credential value (CWE-798)
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.ITSM.ServiceNow.Bindings = []ServiceNowBinding{tc.binding}
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid ServiceNow binding was accepted")
			}
		})
	}
}

// A ServiceNow binding names the one tenant that may use it. A binding with no
// tenant, or one that does not name a tenant UUID, is refused at startup (C0091).
func TestC0091ServiceNowBindingRequiresATenant(t *testing.T) {
	binding := func(tenant string) *Config {
		c := &Config{}
		c.ITSM.ServiceNow.Bindings = []ServiceNowBinding{{TenantID: tenant, // #nosec G101 -- a reference to an environment variable name, not a credential value (CWE-798)
			InstanceURL: "https://example.service-now.com", TokenRef: "env:TRSTCTL_SERVICENOW_TOKEN"}}
		return c
	}
	mentions := func(errs []error, want string) bool {
		for _, err := range errs {
			if strings.Contains(err.Error(), want) {
				return true
			}
		}
		return false
	}
	if errs := validateITSM(binding("")); !mentions(errs, "bindings[0].tenant_id is required") {
		t.Fatalf("a binding with no tenant was accepted: %v", errs)
	}
	if errs := validateITSM(binding("tenant-acme")); !mentions(errs, "bindings[0].tenant_id must be a tenant UUID") {
		t.Fatalf("a binding with a non-UUID tenant was accepted: %v", errs)
	}
	if errs := validateITSM(binding("6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f")); mentions(errs, "tenant_id") {
		t.Fatalf("a tenant-bound binding was refused: %v", errs)
	}
}
