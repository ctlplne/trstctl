// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A207: tenant custom roles. A role name resolves to the built-in (or
// deployment-configured) role of that name, else to the tenant's custom role,
// read per request so a changed or deleted role applies on every replica at
// once. A name that is neither grants nothing.

type tenantCustomRoleRequest struct {
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	// Reason says why, where a second person decides a change that lets the holders decide.
	Reason string `json:"reason,omitempty"`
}

// resolveRoles returns the roles the names grant in the tenant.
func (a *API) resolveRoles(ctx context.Context, tenantID string, names []string) (map[string]authz.Role, error) {
	out := make(map[string]authz.Role, len(names))
	var custom []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if role, ok := a.roles.Role(name); ok {
			out[name] = role
		} else if name != "" {
			custom = append(custom, name)
		}
	}
	if len(custom) == 0 || a.store == nil || tenantID == "" {
		return out, nil
	}
	defined, err := a.store.ListTenantCustomRoles(ctx, tenantID, custom...)
	if err != nil {
		return nil, err
	}
	for _, role := range defined {
		perms := make([]authz.Permission, 0, len(role.Permissions))
		for _, p := range role.Permissions {
			perms = append(perms, authz.Permission(p))
		}
		out[role.Name] = authz.Role{Name: role.Name, Permissions: perms}
	}
	return out, nil
}

// requireHeldPermissions refuses defining or assigning a role broader than the
// caller: every permission in it must be one the caller holds.
func requireHeldPermissions(ctx context.Context, tenantID string, perms []string, what string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal")
	}
	target := authz.Scope{TenantID: tenantID}
	for _, p := range perms {
		if !principal.Can(authz.Permission(p), target) {
			return errStatus(http.StatusForbidden, "cannot "+what+" a role with the permission "+p+" that you do not hold")
		}
	}
	return nil
}

func mapTenantCustomRoleError(err error) error {
	var invalid *orchestrator.InvalidTenantCustomRoleError
	switch {
	case errors.As(err, &invalid):
		return errStatus(http.StatusUnprocessableEntity, strings.TrimPrefix(invalid.Error(), "orchestrator: "))
	case errors.Is(err, orchestrator.ErrTenantCustomRoleHeld):
		return errStatus(http.StatusConflict, "members still hold this role; remove it from them first")
	case errors.Is(err, pgx.ErrNoRows):
		return errStatus(http.StatusNotFound, "custom role not found")
	}
	return err
}

//trstctl:mutation
func (a *API) defineTenantCustomRole(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "custom roles are not configured")
		}
		name := strings.TrimSpace(r.PathValue("name"))
		var req tenantCustomRoleRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := requireHeldPermissions(ctx, tenantID, req.Permissions, "define"); err != nil {
			return 0, nil, err
		}
		ctx, err := a.decideRoleRedefinition(ctx, tenantID, changeRequester(ctx), r.Header.Get("Idempotency-Key"), name, req.Permissions, req.Reason)
		if err != nil {
			return 0, nil, err
		}
		role, err := a.defineTenantCustomRoleGuarded(ctx, tenantID, projections.TenantCustomRoleUpserted{
			Name: name, Description: strings.TrimSpace(req.Description), Permissions: req.Permissions,
		})
		if err != nil {
			return 0, nil, mapTenantCustomRoleError(err)
		}
		return http.StatusOK, roleResponse{Name: role.Name, Description: role.Description, Permissions: role.Permissions, Custom: true}, nil
	})
}

//trstctl:mutation
func (a *API) deleteTenantCustomRole(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "custom roles are not configured")
		}
		if err := a.orch.DeleteTenantCustomRole(ctx, tenantID, strings.TrimSpace(r.PathValue("name"))); err != nil {
			return 0, nil, mapTenantCustomRoleError(err)
		}
		return http.StatusNoContent, nil, nil
	})
}

// validateRoleNameShapes checks role names where no tenant is bound (a baseline
// document): each is a built-in or configured role, or a well-formed custom
// role name whose definition the tenant-bound apply step requires.
func (a *API) validateRoleNameShapes(roles []string) error {
	for _, name := range roles {
		if name == "" {
			return errStatus(http.StatusBadRequest, "role names must be non-empty")
		}
		if _, ok := a.roles.Role(name); ok {
			continue
		}
		if projections.ValidateTenantCustomRoleName(name) != nil {
			return errStatus(http.StatusUnprocessableEntity, "unknown role "+name)
		}
	}
	return nil
}

// defineTenantCustomRoleGuarded redefines a custom role. Changing the
// permissions of a role members already hold changes their live access, so it
// takes the same authority and decision record as assigning the role (C0288):
// access:role.assign, no self-held role, and an allow or deny decision.
func (a *API) defineTenantCustomRoleGuarded(ctx context.Context, tenantID string, def projections.TenantCustomRoleUpserted) (store.TenantCustomRole, error) {
	return a.defineHeldCustomRole(ctx, tenantID, def, func() error { return a.authorizeHeldRoleRedefinition(ctx, tenantID, def.Name) })
}

// defineBaselineCustomRole is a tenant baseline restoring a custom role. The
// baseline is applied by another plane (a Provider tenant template), not by a
// tenant principal, so the authority for changing a held role's permissions is
// that plane's authenticated actor applying this reviewed baseline: it must be
// present, and the change is recorded as the same role-assign decision a
// tenant redefinition records, attributed to that actor and baseline (C0288).
func (a *API) defineBaselineCustomRole(ctx context.Context, tenantID string, origin baselineOrigin, def projections.TenantCustomRoleUpserted) (store.TenantCustomRole, error) {
	return a.defineHeldCustomRole(ctx, tenantID, def, func() error {
		if principal, ok := ctx.Value(principalCtxKey).(authz.Principal); ok && principal.Subject != "" {
			return a.authorizeHeldRoleRedefinition(ctx, tenantID, def.Name)
		}
		actor, ok := events.ActorFromContext(ctx)
		if !ok || strings.TrimSpace(actor.Subject) == "" {
			return errStatus(http.StatusUnauthorized, "missing authenticated actor for a baseline role redefinition")
		}
		return a.recordRoleAssignDecision(ctx, tenantID, authz.Principal{Subject: actor.Subject, TenantID: tenantID},
			"custom-role:"+def.Name, []string{def.Name}, "allow", "applied by "+origin.label)
	})
}

// defineHeldCustomRole defines a custom role, calling authorize first when the
// change alters the permissions of a role members already hold.
func (a *API) defineHeldCustomRole(ctx context.Context, tenantID string, def projections.TenantCustomRoleUpserted, authorize func() error) (store.TenantCustomRole, error) {
	if a.store != nil {
		existing, err := a.store.GetTenantCustomRole(ctx, tenantID, def.Name)
		switch {
		case err == nil:
			if !sameStringSet(existing.Permissions, def.Permissions) {
				holders, herr := a.store.TenantCustomRoleHolders(ctx, tenantID, def.Name)
				if herr != nil {
					return store.TenantCustomRole{}, herr
				}
				if holders > 0 {
					if gerr := authorize(); gerr != nil {
						return store.TenantCustomRole{}, gerr
					}
				}
			}
		case errors.Is(err, pgx.ErrNoRows) || store.IsNotFound(err):
		default:
			return store.TenantCustomRole{}, err
		}
	}
	return a.orch.DefineTenantCustomRole(ctx, tenantID, def)
}

func (a *API) authorizeHeldRoleRedefinition(ctx context.Context, tenantID, name string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal for role redefinition")
	}
	reason := ""
	if !principal.Can(authz.AccessRoleAssign, authz.Scope{TenantID: tenantID}) {
		reason = string(authz.AccessRoleAssign) + " is required to change the permissions of a role members hold"
	} else if a.store == nil {
		// no member projection to consult
	} else if self, err := a.store.GetTenantMember(ctx, tenantID, principal.Subject); err == nil {
		for _, held := range self.Roles {
			if strings.TrimSpace(held) == name {
				reason = "self role assignment is not allowed: you hold the " + name + " role"
			}
		}
	}
	subject := "custom-role:" + name
	if reason != "" {
		if err := a.recordRoleAssignDecision(ctx, tenantID, principal, subject, []string{name}, "deny", reason); err != nil {
			return err
		}
		return errStatus(http.StatusForbidden, reason)
	}
	return a.recordRoleAssignDecision(ctx, tenantID, principal, subject, []string{name}, "allow", "")
}

func sameStringSet(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}
