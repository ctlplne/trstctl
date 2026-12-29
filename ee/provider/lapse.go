// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/license"
)

// A license that ran out stops new work. It does not keep anybody in: access can still
// be taken away, by the directory and in the console.

const providerSCIMLapsedDetail = "The Provider license has run out: the directory can still deactivate operators and take roles away, " +
	"but it cannot add or reactivate an operator or give a role. Renew the license to do that."

func providerSCIMLapsed() error {
	return scim.BulkRefusal{Status: http.StatusForbidden, ScimType: "mutability", Detail: providerSCIMLapsedDetail}
}

func (h *providerSCIMHandler) lapsed() bool { return h.writable != nil && !h.writable() }

// onlyTakesAway reports whether the operator's new state holds nothing that the current one
// did not: no new person, no reactivation, no new name to sign in under and no added permission.
func (h *providerSCIMHandler) onlyTakesAway(ctx context.Context, current, next OperatorIdentity, known bool) (bool, error) {
	if !next.Active {
		return true, nil
	}
	if !known || !current.Active || next.ExternalID != current.ExternalID || next.UserName != current.UserName {
		return false, nil
	}
	if next.Role == current.Role || next.Role == "" {
		return true, nil
	}
	held, err := h.rolePermissions(ctx, current.Role)
	if err != nil {
		return false, err
	}
	wanted, err := h.rolePermissions(ctx, next.Role)
	if err != nil {
		return false, err
	}
	for _, permission := range wanted {
		if !slices.Contains(held, permission) {
			return false, nil
		}
	}
	return true, nil
}

func (h *providerSCIMHandler) rolePermissions(ctx context.Context, role OperatorRole) ([]Permission, error) {
	if builtInRole(role) {
		return builtInPermissions(role), nil
	}
	store, ok := h.access.(RoleStore)
	if !ok {
		return nil, nil
	}
	roles, err := store.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	for _, defined := range roles {
		if defined.Name == string(role) {
			return defined.Permissions, nil
		}
	}
	return nil, nil
}

// takesAccessAway reports whether the console request only removes an operator's access.
func takesAccessAway(r *http.Request) bool {
	rest, operators := strings.CutPrefix(r.URL.Path, "/provider/v1/operators/")
	return r.Method == http.MethodPost && operators && (strings.HasSuffix(rest, "/leave") || strings.HasSuffix(rest, "/revocations"))
}

// removalPermission is requirePermission for what only takes access away.
func (s *Service) removalPermission(ctx context.Context, actor Operator, perm Permission) error {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return ErrUnlicensed
	}
	_, err := s.heldPermissions(ctx, actor, perm)
	return err
}
