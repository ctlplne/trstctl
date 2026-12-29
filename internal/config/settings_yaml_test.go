// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestTheSettingsFileMayBeYAML(t *testing.T) {
	fromYAML, err := Parse([]byte(`# the names of each organization
ca:
  tenant_dns_namespaces:
    11111111-1111-1111-1111-111111111111: [apps.example.com]
auth:
  oidc:
    enabled: true
    issuer: https://login.example.com/
    tenant_mappings:
      - {group: "admins", tenant_id: 11111111-1111-1111-1111-111111111111, roles: [admin]}
  abac:
    environment: {change_window: "false"}
    module: |
      package trstctl.abac
      default deny := false
lifecycle:
  not_before_skew: 30s
pam: {required_approvals: 2}
`))
	if err != nil {
		t.Fatal(err)
	}
	fromJSON, err := Parse([]byte(`{"ca": {"tenant_dns_namespaces": {"11111111-1111-1111-1111-111111111111": ["apps.example.com"]}},
		"auth": {"oidc": {"enabled": true, "issuer": "https://login.example.com/",
			"tenant_mappings": [{"group": "admins", "tenant_id": "11111111-1111-1111-1111-111111111111", "roles": ["admin"]}]},
			"abac": {"environment": {"change_window": "false"}, "module": "package trstctl.abac\ndefault deny := false\n"}},
		"lifecycle": {"not_before_skew": "30s"}, "pam": {"required_approvals": 2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromYAML, fromJSON) {
		t.Fatal("the same settings in YAML and in JSON differ")
	}
}

func TestAWrongYAMLSettingsFileSaysWhere(t *testing.T) {
	for name, c := range map[string]struct{ file, want string }{
		"twice":         {"server:\n  addr: a:1\nserver:\n  addr: b:2\n", `line 3: "server" appears twice`},
		"anchor":        {"server: &s\n  addr: a:1\npam: *s\n", "line 3: anchors and aliases are not supported"},
		"two documents": {"server:\n  addr: a:1\n---\npam: {}\n", "more than one YAML document"},
		"a credential":  {"auth:\n  oidc:\n    client_secret: hunter2\n", "config.auth.oidc.client_secret: a YAML settings file cannot hold a credential itself"},
		"no settings":   {"just words\n", "names and values"},
		"wrong indent":  {"server:\n  addr: a:1\n   log: x\n", "line 3"},
	} {
		if _, err := Parse([]byte(c.file)); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v, want it to name %q", name, err, c.want)
		}
	}
}

// A misspelled setting has no effect, and nothing else would say so. It does not stop the
// start: the file may be written for a newer release than the one that runs.
func TestUnknownSettingsAreNamedWithTheOneThatWasMeant(t *testing.T) {
	cfg, err := Parse([]byte(`_comment: written by hand
ca:
  policy: {enabled: true, requre_approval: true}
  tenant_dns_namespaces: {anything: [a.test]}
auth:
  oidc:
    tenant_mappings:
      - {group: a, tenant_id: b, rolls: [admin]}
future_section: {on: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []UnknownSetting{
		{"auth.oidc.tenant_mappings[0].rolls", "auth.oidc.tenant_mappings[0].roles"},
		{"ca.policy.requre_approval", "ca.policy.require_approval"},
		{"future_section", ""},
	}
	if !reflect.DeepEqual(cfg.UnknownSettings, want) {
		t.Fatalf("unknown settings = %+v, want %+v", cfg.UnknownSettings, want)
	}
}

func TestOIDCAsksForFurtherScopes(t *testing.T) {
	cfg := Default()
	cfg.applyEnv(func(name string) string {
		return map[string]string{"TRSTCTL_AUTH_OIDC_SCOPES": "groups, offline_access"}[name]
	})
	if want := []string{"groups", "offline_access"}; !reflect.DeepEqual(cfg.Auth.OIDC.Scopes, want) {
		t.Fatalf("scopes = %q, want %q", cfg.Auth.OIDC.Scopes, want)
	}
	for scope, valid := range map[string]bool{"groups": true, "api://app/.default": true, "groups roles": false, "a\"b": false, "": false} {
		refused := false
		for _, err := range (OIDC{Scopes: []string{scope}}).validate() {
			refused = refused || strings.Contains(err.Error(), "auth.oidc.scopes")
		}
		if refused == valid {
			t.Errorf("scope %q: refused = %v", scope, refused)
		}
	}
}
