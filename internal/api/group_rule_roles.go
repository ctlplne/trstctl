// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"slices"

	"trstctl.com/trstctl/internal/tenantsignin"
)

// WithRuleRoles names, per tenant, the roles that the group rules of the settings file give
// at sign-in or through provisioning.
func WithRuleRoles(roles map[string]map[string]bool) Option {
	return func(c *config) { c.ruleRoles = roles }
}

// roleGivenByRule reports whether a group rule gives the role: one of the settings file, or
// one of the sign-in that was recorded for the organization and is switched on.
func (a *API) roleGivenByRule(ctx context.Context, tenantID, role string) (bool, error) {
	if a.ruleRoles[tenantID][role] {
		return true, nil
	}
	if a.signInSource == nil {
		return false, nil
	}
	state, err := a.signInSource.State(ctx, tenantID)
	if errors.Is(err, tenantsignin.ErrNotKept) || (err == nil && state.Live == nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(state.Live.Groups, func(m tenantsignin.Mapping) bool { return slices.Contains(m.Roles, role) }), nil
}
