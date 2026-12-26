// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// SetProviderPermissions records what the tenant allows or refuses a
// managed-service provider to do to it. operations maps a class (read,
// configure, brand, export, enroll, suspend, offboard) to allow or refuse; a
// class it does not name keeps its value. Each change is a
// tenant.provider_permissions.set event in the tenant's own history.
func (o *Orchestrator) SetProviderPermissions(ctx context.Context, tenantID string, operations map[string]string, by string, byHost bool) (projections.ProviderPermissionsSet, error) {
	by = strings.TrimSpace(by)
	if by == "" {
		return projections.ProviderPermissionsSet{}, errors.New("orchestrator: a provider-permissions change needs the operator who made it")
	}
	if len(operations) == 0 {
		return projections.ProviderPermissionsSet{}, errors.New("orchestrator: a provider-permissions change needs at least one class")
	}
	for class, mode := range operations {
		if !store.ValidProviderPermissionClass(class) {
			return projections.ProviderPermissionsSet{}, fmt.Errorf("orchestrator: %q is not a provider-permission class", class)
		}
		if !store.ValidProviderPermissionMode(mode) {
			return projections.ProviderPermissionsSet{}, fmt.Errorf("orchestrator: %q is not a provider-permission mode (allow or refuse)", mode)
		}
	}
	set := projections.ProviderPermissionsSet{Operations: operations, SetBy: by, SetAt: time.Now().UTC(), ByHost: byHost}
	raw, err := json.Marshal(set)
	if err != nil {
		return projections.ProviderPermissionsSet{}, err
	}
	if _, err := o.emit(ctx, projections.EventProviderPermissionsSet, tenantID, raw); err != nil {
		return projections.ProviderPermissionsSet{}, err
	}
	return set, nil
}
