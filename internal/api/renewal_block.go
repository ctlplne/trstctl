// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"

	"trstctl.com/trstctl/internal/store"
)

// renewalBlock says why a renewal of the identity could not be carried out, by
// the same rule that the scheduler holds renewals by.
func (a *API) renewalBlock(ctx context.Context, tenantID string, identity store.Identity) (store.RenewalBlock, error) {
	var external func(context.Context, string, string) (bool, error)
	if a.externalCAs != nil {
		external = func(ctx context.Context, tenantID, id string) (bool, error) {
			cas, err := a.externalCAs.ListExternalCAs(ctx, tenantID)
			if err != nil {
				return false, err
			}
			for _, c := range cas {
				if c.ID == id {
					return c.Status == "available", nil
				}
			}
			return false, nil
		}
	}
	return a.store.RenewalBlockFor(ctx, tenantID, identity, external)
}
