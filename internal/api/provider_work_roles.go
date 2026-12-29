// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"

	"trstctl.com/trstctl/internal/authz"
)

// providerWorkRole is a role the tenant may allow its provider, with what the provider's staff
// could then do.
type providerWorkRole struct {
	Name   string   `json:"name"`
	Custom bool     `json:"custom"`
	Can    []string `json:"can"`
}

// providerWorkCapabilities is what a person wants to know before allowing a role, and the rights
// that give it. Approvals, members, access keys and the provider's permissions are not listed:
// no work session has them.
var providerWorkCapabilities = []struct {
	name   string
	rights []authz.Permission
}{
	{"read_secrets", []authz.Permission{authz.SecretsRead}},
	{"change_secrets", []authz.Permission{authz.SecretsWrite}},
	{"issue_certificates", []authz.Permission{authz.CertsIssue}},
	{"revoke_certificates", []authz.Permission{authz.CertsRevoke}},
	{"request_certificates", []authz.Permission{authz.CertsRequest}},
	{"enroll_hosts", []authz.Permission{authz.AgentsWrite}},
	{"change_authorities", []authz.Permission{authz.IssuersWrite}},
	{"use_keys", []authz.Permission{authz.KeysWrite, authz.KeysSign}},
	{"change_deployments", []authz.Permission{authz.ConnectorsWrite}},
	{"change_rules", []authz.Permission{authz.ProfilesWrite, authz.PolicyWrite}},
	{"open_privileged_sessions", []authz.Permission{authz.AccessSessionsOpen}},
	{"read_recordings", []authz.Permission{authz.RecordingsRead}},
	{"read_inventory", []authz.Permission{authz.CertsRead, authz.IdentitiesRead}},
}

// providerWorkBuiltinRoles are the built-in roles meant for a person.
var providerWorkBuiltinRoles = []string{"operator", "viewer", "auditor", "ra-officer", "admin"}

// providerCapabilities derives from a role's permissions what a work session with it can do.
func providerCapabilities(role authz.Role) []string {
	can := []string{}
	for _, capability := range providerWorkCapabilities {
		for _, right := range capability.rights {
			if role.Allows(right) {
				can = append(can, capability.name)
				break
			}
		}
	}
	return can
}

func (a *API) providerWorkRoleChoices(ctx context.Context, tenantID string) ([]providerWorkRole, error) {
	out := []providerWorkRole{}
	for _, name := range providerWorkBuiltinRoles {
		if role, ok := a.roles.Role(name); ok {
			out = append(out, providerWorkRole{Name: name, Can: providerCapabilities(role)})
		}
	}
	custom, err := a.store.ListTenantCustomRoles(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, defined := range custom {
		role := authz.Role{Name: defined.Name}
		for _, permission := range defined.Permissions {
			role.Permissions = append(role.Permissions, authz.Permission(permission))
		}
		out = append(out, providerWorkRole{Name: defined.Name, Custom: true, Can: providerCapabilities(role)})
	}
	return out, nil
}
