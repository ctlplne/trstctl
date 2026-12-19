// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestParseRefusesRepeatedConfigurationSettings(t *testing.T) {
	for _, tc := range []struct {
		name, document, path string
	}{
		{"section", `{"secret_integrations":{"dynamic_providers":[{"id":"reports"}]},"secret_integrations":{"dynamic_providers":[]}}`, "secret_integrations"},
		{"section case", `{"SECRETS":{"enable_api":true},"secrets":{"enable_api":false}}`, "secrets"},
		{"source list", `{"secret_integrations":{"dynamic_providers":[{"id":"reports"}],"dynamic_providers":[{"id":"metrics"}]}}`, "secret_integrations.dynamic_providers"},
		{"escaped name", `{"secret_integrations":{"dynamic_providers":[],"dynamic_provid\u0065rs":[]}}`, "secret_integrations.dynamic_providers"},
		{"source property", `{"secret_integrations":{"dynamic_providers":[{},{"id":"reports","ID":"metrics"}]}}`, "secret_integrations.dynamic_providers[1].id"},
		{"binding", `{"secret_integrations":{"dynamic_providers":[{"role_bindings":{"private-label":"private-value","private-label":"reader"}}]}}`, "secret_integrations.dynamic_providers[0].role_bindings"},
		{"unrelated section", `{"server":{"addr":"private-value","Addr":"localhost:0"}}`, "server.addr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.document))
			if err == nil || !strings.Contains(err.Error(), "duplicate") || !strings.Contains(err.Error(), tc.path) || strings.Contains(err.Error(), "private-") {
				t.Fatalf("expected safe duplicate setting error with path %s, got %v", tc.path, err)
			}
		})
	}
}

func TestParseKeepsDistinctSourceEntriesAndCaseSensitiveMappings(t *testing.T) {
	cfg, err := Parse([]byte(`{
 "SECRETS":{"enable_api":true},
 "secret_integrations":{"dynamic_providers":[
 {"id":"reports","role_bindings":{"reader":"a","Reader":"b"}},
 {"id":"metrics","role_bindings":{"reader":"c"}}
 ]},
 "server":null, "future_setting":{"id":true}
 }`))
	if err != nil {
		t.Fatal(err)
	}
	sources := cfg.SecretIntegrations.DynamicProviders
	if !cfg.Secrets.EnableAPI || len(sources) != 2 || sources[0].ID != "reports" || sources[1].ID != "metrics" || sources[0].RoleBindings["reader"] != "a" || sources[0].RoleBindings["Reader"] != "b" || sources[1].RoleBindings["reader"] != "c" {
		t.Fatal("distinct entries changed while loading settings")
	}
}
