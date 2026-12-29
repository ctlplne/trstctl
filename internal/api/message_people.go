// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
)

// ReaderSight reports what the person with this sign-in subject may see, for a message
// that is written to that person.
func (a *API) ReaderSight(ctx context.Context, tenantID, subject string) (notify.Sight, error) {
	member, err := a.personAuthority(ctx, tenantID, subject)
	if err != nil {
		return notify.Sight{}, err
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
		return notify.Sight{}, err
	}
	may := func(right authz.Permission) bool {
		return slices.ContainsFunc(roles, func(name string) bool { return resolved[name].Allows(right) })
	}
	return notify.Sight{People: may(authz.AccessRead), Certificates: may(authz.CertsRead),
		Places: may(authz.ConnectorsRead), Owners: may(authz.OwnersRead)}, nil
}
