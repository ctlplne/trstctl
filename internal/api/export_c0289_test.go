// SPDX-License-Identifier: BUSL-1.1

package api

import "context"

// SetDeploymentTenantCountForTest stands in for the store's bounded tenant
// count so the posture gate can be exercised without a database.
func SetDeploymentTenantCountForTest(a *API, fn func(context.Context) (int, error)) {
	a.deploymentTenantCount = fn
}
