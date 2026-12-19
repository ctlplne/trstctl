// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPrepareSourcePreservesHostConfiguration(t *testing.T) {
	oldSource := `{"tenant_id":"another","id":"reports","type":"postgresql","admin_dsn_ref":"secret://orders/issuer","database":"analytics","schema":"public","max_ttl":"15m","allowed_roles":["reader"]}`
	extra := `"future": { "wide":9007199254740993, "label":"\\u003ctest", "nested": [ { "secrets": null } ] }`
	source := DynamicSecretProviderConfig{TenantID: "team", ID: "reports", Type: "postgresql", AdminDSNRef: "secret://orders/issuer", Database: "analytics", Schema: "public", AllowedRoles: []string{"reader"}, MaxTTL: "15m"}
	for _, test := range []struct {
		name, settings       string
		enable, viaEnv, fail bool
		count                int
	}{
		{"empty", `{}`, true, false, false, 1},
		{"unset", "{}", false, false, true, 0},
		{"disabled explicitly", `{"secrets":{"enable_api":false}}`, false, false, true, 0},
		{"disabled by environment", `{"secrets":{"enable_api":true}}`, true, true, true, 0},
		{"activate existing object", `{"Secrets":{"Enable_API":false,"extra":5},"Secret_Integrations":{"dynamic_providers":[]}}`, true, false, false, 1},
		{"add missing properties", `{"secrets":{"future":true},"secret_integrations":{"other":[42]}}`, true, false, false, 1},
		{"both missing", `{"server":{"addr":"127.0.0.1:8080"}}`, true, false, false, 1},
		{"escaped path and retained tenant", `{"SECRETS":{"enable_api":true},"secret_integra\u0074ions":{"DyNAMIC_PROVIDERS":[` + oldSource + `  ]}}`, false, false, false, 2},
		{"null list", `{"secrets":null,"secret_integrations":{"dynamic_providers":null}}`, true, false, false, 1},
		{"null object", `{"secrets":{"enable_api":null},"secret_integrations":null}`, true, false, false, 1},
		{"repeated property", `{"secrets":{},"SECRETS":{}}`, true, false, true, 0},
		{"bad source list", `{"secret_integrations":{"dynamic_providers":{}}}`, true, false, true, 0},
		{"repeated id", `{"secret_integrations":{"dynamic_providers":[{"tenant_id":"team","id":"reports","type":"postgresql","admin_dsn_ref":"secret://orders/issuer","database":"a","schema":"a","allowed_roles":["reader"]}]}}`, true, false, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := []byte("{" + extra)
			if len(test.settings) > 2 {
				input = append(input, ',')
				input = append(input, test.settings[1:len(test.settings)-1]...)
			}
			input = append(input, '}')
			original := bytes.Clone(input)
			env := func(key string) string {
				if test.viaEnv && key == "TRSTCTL_SECRETS_ENABLE_API" {
					return "false"
				}
				return ""
			}
			data, cfg, err := PrepareSource(input, source, test.enable, env)
			if !bytes.Equal(input, original) {
				t.Fatal("base document modified")
			}
			if test.fail {
				if err == nil || data != nil || cfg != nil {
					t.Fatal("invalid plan returned")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid(data) || !bytes.Contains(data, []byte(extra)) || !cfg.Secrets.EnableAPI || len(cfg.SecretIntegrations.DynamicProviders) != test.count {
				t.Fatal("provider or unrecognized host data changed")
			}
			if test.count == 2 && !bytes.Contains(data, []byte(oldSource)) {
				t.Fatal("changed existing tenant's source")
			}
			reread, err := Parse(data)
			if err != nil || !reread.Secrets.EnableAPI || len(reread.SecretIntegrations.DynamicProviders) != test.count || reread.SecretIntegrations.DynamicProviders[test.count-1].TenantID != "team" {
				t.Fatal("proposed file does not reload")
			}
		})
	}
}
