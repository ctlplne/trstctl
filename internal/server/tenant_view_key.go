// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/tenantview"

const tenantViewKeyLabel = "trstctl.tenant-view.counter-mask.v1"

// attachTenantViewKey gives the tenant-facing number masking its key (C0543,
// M0067). The key is derived from the deployment key, so every replica masks
// alike and a value handed out before a restart or a deployment-key rotation
// is still understood after it. A key that cannot derive (a test double)
// leaves the per-process random key in place: numbers stay hidden, they just
// do not outlive the process.
func attachTenantViewKey(deployment sealKeyWrapper) {
	deriver, ok := deployment.(privacyRefDeriver)
	if !ok {
		return
	}
	key, err := deriver.DerivedDigest([]byte(tenantViewKeyLabel), nil)
	if err != nil || len(key) == 0 {
		return
	}
	tenantview.SetKey(key)
}
