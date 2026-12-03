// SPDX-License-Identifier: BUSL-1.1

package api

import "context"

// SetRoleGrantPendingHookForTest lets the external test package stand in for the
// pending-role-grant lookup without a database.
func SetRoleGrantPendingHookForTest(a *API, fn func(ctx context.Context, tenantID, commonName string) (bool, error)) {
	a.roleGrantPendingHook = fn
}
