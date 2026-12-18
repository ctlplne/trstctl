// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

func TestDynamicMySQLSourceRequirements(t *testing.T) {
	for _, source := range dynamicSecretSupportedProviders() {
		if source.Type != "mysql" {
			continue
		}
		fields := make(map[string]dynamicSecretProviderRequirement)
		for _, f := range source.Requirements {
			if _, duplicate := fields[f.Key]; duplicate {
				t.Fatalf("duplicate field %s", f.Key)
			}
			fields[f.Key] = f
		}
		for _, key := range []string{"admin_dsn_ref", "database", "addr", "account_host"} {
			if !fields[key].Required {
				t.Errorf("missing required %s", key)
			}
		}
		for _, key := range []string{"tls_ca_ref", "tls_server_name", "allow_static_rotation", "allow_wildcard_account_host"} {
			if value, ok := fields[key]; !ok || value.Required {
				t.Errorf("missing optional %s", key)
			}
		}
		if fields["tls_ca_ref"].Kind != "credential_reference" {
			t.Error("private CA must be a reference")
		}
		for _, s := range []string{"PROCESS", "CONNECTION_ADMIN", "tls=true"} {
			if !strings.Contains(fields["admin_dsn_ref"].Description, s) {
				t.Errorf("missing operator prerequisite %s", s)
			}
		}
		return
	}
	t.Fatal("MySQL absent")
}
