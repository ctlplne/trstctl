// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/config"

// ruleRoles collects, per tenant, the roles that a mapping of the settings file gives to
// whoever matches it, through any way of signing in or through provisioning.
func ruleRoles(d Deps) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	give := func(tenantID, role string) {
		if out[tenantID] == nil {
			out[tenantID] = map[string]bool{}
		}
		out[tenantID][role] = true
	}
	for _, way := range []struct {
		enabled  bool
		mappings []config.TenantMapping
	}{{d.OIDC.Enabled, d.OIDC.TenantMappings}, {d.SAML.Enabled, d.SAML.TenantMappings}, {d.LDAP.Enabled, d.LDAP.TenantMappings},
		{d.Kerberos.Enabled, d.Kerberos.TenantMappings}, {d.NTLM.Enabled, d.NTLM.TenantMappings}} {
		for _, mapping := range way.mappings {
			for _, role := range mapping.Roles {
				if way.enabled {
					give(mapping.TenantID, role)
				}
			}
		}
	}
	if d.SCIM.Enabled {
		for _, token := range d.SCIM.Tokens {
			for _, role := range token.GroupRoles {
				give(token.TenantID, role)
			}
		}
	}
	return out
}
