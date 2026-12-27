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

// ProviderPermissionsChange is what a tenant sets. A nil or empty part keeps the earlier choice.
type ProviderPermissionsChange struct {
	Operations        map[string]string
	WorkRoles         []string
	MaxHostTokenHours *int
}

// SetProviderPermissions records what the tenant allows or refuses a
// managed-service provider to do to it. Operations maps a class (read,
// configure, brand, export, enroll, suspend, offboard) to allow or refuse; a
// class it does not name keeps its value. Each change is a
// tenant.provider_permissions.set event in the tenant's own history.
func (o *Orchestrator) SetProviderPermissions(ctx context.Context, tenantID string, change ProviderPermissionsChange, by string, byHost bool) (projections.ProviderPermissionsSet, error) {
	by = strings.TrimSpace(by)
	if by == "" {
		return projections.ProviderPermissionsSet{}, errors.New("orchestrator: a provider-permissions change needs the operator who made it")
	}
	if len(change.Operations) == 0 && change.WorkRoles == nil && change.MaxHostTokenHours == nil {
		return projections.ProviderPermissionsSet{}, errors.New("orchestrator: a provider-permissions change needs something to change")
	}
	for class, mode := range change.Operations {
		if !store.ValidProviderPermissionClass(class) {
			return projections.ProviderPermissionsSet{}, fmt.Errorf("orchestrator: %q is not a provider-permission class", class)
		}
		if !store.ValidProviderPermissionMode(mode) {
			return projections.ProviderPermissionsSet{}, fmt.Errorf("orchestrator: %q is not a provider-permission mode (allow or refuse)", mode)
		}
	}
	operations := change.Operations
	if operations == nil {
		operations = map[string]string{}
	}
	set := projections.ProviderPermissionsSet{Operations: operations, SetBy: by, SetAt: time.Now().UTC(), ByHost: byHost,
		WorkRoles: change.WorkRoles, MaxHostTokenHours: change.MaxHostTokenHours}
	if err := o.emitJSON(ctx, projections.EventProviderPermissionsSet, tenantID, set); err != nil {
		return projections.ProviderPermissionsSet{}, err
	}
	return set, nil
}

// OpenProviderWork records that a provider's operator may work in the tenant until it ends.
func (o *Orchestrator) OpenProviderWork(ctx context.Context, tenantID string, change projections.ProviderWorkChanged) error {
	return o.emitJSON(ctx, projections.EventProviderWorkOpened, tenantID, change)
}

// EndProviderWork records the end of one work session.
func (o *Orchestrator) EndProviderWork(ctx context.Context, tenantID string, change projections.ProviderWorkChanged) error {
	return o.emitJSON(ctx, projections.EventProviderWorkEnded, tenantID, change)
}

// RecordProviderWorkAction records one change made in a work session.
func (o *Orchestrator) RecordProviderWorkAction(ctx context.Context, tenantID string, change projections.ProviderWorkChanged) error {
	return o.emitJSON(ctx, projections.EventProviderWorkAction, tenantID, change)
}

func (o *Orchestrator) emitJSON(ctx context.Context, eventType, tenantID string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, raw)
	return err
}
