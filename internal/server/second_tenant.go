// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

// admitSecondTenant refuses a second tenant that would stop the first one's renewals.
//
// Tenants share the built-in issuing CA. Once there are two of them it signs only DNS names
// the deployment operator assigned to each tenant (ca.tenant_dns_namespaces), so without
// any assignment the registration itself ended every issuance and renewal of the tenant
// that was already there, and nobody was told. A tenant without a live certificate of that
// CA has nothing to lose, and allow is the operator's word that this is intended.
func admitSecondTenant(ctx context.Context, st *store.Store, assigned tenantnames.Grants, allow bool) error {
	if allow || len(assigned) != 0 {
		return nil
	}
	first, count, err := st.SoleTenantID(ctx)
	if err != nil || count != 1 {
		return err
	}
	live, err := st.LiveCertificatesOfCA(ctx, first, IssuingCAID())
	if err != nil || live == 0 {
		return err
	}
	return fmt.Errorf("%w: this would be the second tenant. From then on the built-in issuing CA signs only DNS names assigned to each tenant "+
		"under ca.tenant_dns_namespaces, and none are assigned, so tenant %s could no longer renew its %d live certificates from it. "+
		"Assign the names of every tenant that uses this CA and restart the control plane, then register the tenant",
		api.ErrUnassignedTenantNames, first, live)
}
