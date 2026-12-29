// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

// A PostgreSQL target takes any role its provider enables and classifies: by
// its name (readwrite, writer, read, readonly, reader) or by the provider's
// role_access. A role with neither is refused with what to do about it.
func TestServedPAMTargetRegistrationAcceptsProviderClassifiedRoles(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		cfg := config.DynamicSecretProviderConfig{
			TenantID: servedTestTenant, ID: "pam-pg-provider", Type: "postgresql",
			AdminDSNRef: "file:/nonexistent/admin-dsn", Database: "postgres", Schema: "public",
			UsernamePrefix: "trstctl_pam", MaxTTL: time.Minute.String(),
			AllowedRoles: []string{"readonly", "readwrite", "dba", "unclassified"},
			RoleAccess:   map[string]string{"dba": "readwrite"},
		}
		provider := newConfiguredDynamicProvider(cfg, map[string]bool{"readonly": true, "readwrite": true, "dba": true, "unclassified": true},
			time.Minute, integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}, nil)
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider}}
		d.PAM = PAMConfig{Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	registrar := seedScopedTokenSubject(t, h.store, h.tenant, "pam-role-registrar", "access:read", "access:targets.write")
	register := func(id, role string) (int, string) {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/targets", registrar, "register-"+id, map[string]any{
			"id": id, "target_type": "postgres", "provider_id": "pam-pg-provider", "allowed_roles": []string{role}})
		return status, string(body)
	}
	for _, role := range []string{"readwrite", "dba"} {
		if status, body := register("pg-"+role, role); status != http.StatusCreated {
			t.Fatalf("role %q the provider classifies = %d %s; want 201", role, status, body)
		}
	}
	status, body := register("pg-unclassified", "unclassified")
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "role_access") {
		t.Fatalf("a role with no access class = %d %s; want 422 that names role_access", status, body)
	}
}
