// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

func TestDocumentAndCacheSourceRequirements(t *testing.T) {
	for _, typ := range []string{"redis", "mongodb"} {
		t.Run(typ, func(t *testing.T) {
			fields := map[string]dynamicSecretProviderRequirement{}
			for _, source := range dynamicSecretSupportedProviders() {
				if source.Type != typ {
					continue
				}
				for _, f := range source.Requirements {
					if _, found := fields[f.Key]; found {
						t.Fatalf("duplicate %s", f.Key)
					}
					fields[f.Key] = f
				}
			}
			required := []string{"database", "admin_dsn_ref"}
			optional := []string{"tls_ca_ref", "tls_server_name", "allow_static_rotation"}
			refs := []string{"tls_ca_ref", "admin_dsn_ref"}
			clues := map[string]string{"admin_dsn_ref": "tls=true", "database": "read"}
			if typ == "redis" {
				required = []string{"addr", "password_ref", "redis_acl_roles", "redis_tls_server_name"}
				optional = []string{"redis_tls_ca_ref", "db"}
				refs = []string{"password_ref", "redis_tls_ca_ref"}
				clues = map[string]string{"password_ref": "default", "redis_acl_roles": "ACL SAVE"}
				if _, ok := fields["allow_static_rotation"]; ok {
					t.Fatal("Redis cannot rotate a stored account")
				}
			}
			for _, key := range required {
				if !fields[key].Required {
					t.Errorf("missing required %s", key)
				}
			}
			for _, key := range optional {
				if field, ok := fields[key]; !ok || field.Required {
					t.Errorf("missing optional %s", key)
				}
			}
			for _, key := range refs {
				if fields[key].Kind != "credential_reference" {
					t.Errorf("%s must be a reference", key)
				}
			}
			for key, want := range clues {
				if !strings.Contains(fields[key].Description, want) {
					t.Errorf("missing %s in %s", want, key)
				}
			}
		})
	}
}
