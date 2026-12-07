// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/tenantview"
)

const tenantViewKeyLabel = "trstctl.tenant-view.counter-mask.v1"

// attachTenantViewKey gives the tenant-facing number masking its key (C0543,
// M0067). The key is derived from the deployment key, so every replica masks
// alike and a value handed out before a restart or a deployment-key rotation
// is still understood after it. A deployment key that cannot derive is
// refused: with a per-process random key, an event reference written before a
// restart would resolve to the wrong outbox row afterwards.
func attachTenantViewKey(deployment sealKeyWrapper) error {
	deriver, ok := deployment.(privacyRefDeriver)
	if !ok {
		return errors.New("tenant view key: the deployment key cannot derive a purpose-bound key")
	}
	key, err := deriver.DerivedDigest([]byte(tenantViewKeyLabel), nil)
	if err != nil || len(key) == 0 {
		return fmt.Errorf("tenant view key: derive from the deployment key: %w", err)
	}
	tenantview.SetKey(key)
	return nil
}
