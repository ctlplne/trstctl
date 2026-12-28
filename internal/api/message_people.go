// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"

	"trstctl.com/trstctl/internal/authz"
)

// MayReadPeople reports whether the person with this sign-in subject may see the
// organization's people (access:read), for a message that goes to them alone. A sign-in
// that is too old for their keys still says who they are.
func (a *API) MayReadPeople(ctx context.Context, tenantID, subject string) (bool, error) {
	member, err := a.personAuthority(ctx, tenantID, subject)
	if err != nil {
		return false, err
	}
	var roles []string
	switch {
	case member.Found && member.Status == "active":
		roles = member.Roles
	case !member.Found && member.SignIn != nil:
		roles = member.SignIn.Roles
	}
	resolved, err := a.resolveRoles(ctx, tenantID, roles)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(roles, func(name string) bool { return resolved[name].Allows(authz.AccessRead) }), nil
}
