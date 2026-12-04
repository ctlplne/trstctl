// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/store"
)

// requireCurrentSecretReferenceRead checks the recorded configurer immediately
// before a worker opens the secret. Losing a project membership, tenant role,
// or live token stops a previously configured notification destination from
// receiving a newer version. Rows without an event actor fail closed.
func (r integrationCredentialResolver) requireCurrentSecretReferenceRead(ctx context.Context, tenantID, ref, configuredBy string) error {
	if r.store == nil || strings.TrimSpace(configuredBy) == "" {
		return credref.ErrReadAuthorityRevoked
	}
	parsed, err := credref.Parse(ref)
	if err != nil {
		return credref.ErrReadAuthorityRevoked
	}
	scope, err := r.store.SecretScopeFor(ctx, tenantID, parsed.Name, configuredBy)
	if err != nil {
		return err
	}
	if scope.Restricted && !scope.CanRead {
		return credref.ErrReadAuthorityRevoked
	}
	holds, err := subjectHoldsPermission(ctx, r.store, tenantID, configuredBy, authz.SecretsRead)
	if err != nil {
		return err
	}
	if holds {
		return nil
	}
	return credref.ErrReadAuthorityRevoked
}

// subjectHoldsPermission reports whether subject currently holds permission
// through a live token scope, a built-in member role or a custom role.
func subjectHoldsPermission(ctx context.Context, st *store.Store, tenantID, subject string, permission authz.Permission) (bool, error) {
	if st == nil || strings.TrimSpace(subject) == "" {
		return false, nil
	}
	held, err := st.GetSubjectStandingAuthority(ctx, tenantID, subject, time.Now().UTC())
	if err != nil {
		return false, err
	}
	for _, scope := range held.TokenScopes {
		if (authz.Role{Permissions: []authz.Permission{authz.Permission(scope)}}).Allows(permission) {
			return true, nil
		}
	}
	builtin := authz.BuiltinRoles()
	var custom []string
	for _, name := range held.MemberRoles {
		if role, ok := builtin[name]; ok {
			if role.Allows(permission) {
				return true, nil
			}
		} else if name != "" {
			custom = append(custom, name)
		}
	}
	if len(custom) > 0 {
		roles, err := st.ListTenantCustomRoles(ctx, tenantID, custom...)
		if err != nil {
			return false, err
		}
		for _, role := range roles {
			for _, granted := range role.Permissions {
				if (authz.Role{Permissions: []authz.Permission{authz.Permission(granted)}}).Allows(permission) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
