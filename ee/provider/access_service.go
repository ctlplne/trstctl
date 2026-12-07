// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/license"
)

// The console uses this same HTTP API. Record the authenticated entry point,
// rather than claiming a request came from a browser based on client input.
const providerHTTPDelegationSource = "provider_api"

// hostCommandDelegationSource marks a delegation written by the offline
// `provider-grant` command on the deployment host. The customer's history
// carries it, so a grant that did not come through the provider API reads as
// such whatever name the command was given.
const hostCommandDelegationSource = "host_cli"

// ListOperatorAccess returns the full Provider authority inventory only to a
// currently MFA-authenticated Provider admin. Ordinary delegated operators do
// not get to enumerate their coworkers or other customers' historical grants.
func (s *Service) ListOperatorAccess(ctx context.Context, actor Operator) ([]OperatorAccess, error) {
	if err := s.requireAdminAccessRead(ctx, actor); err != nil {
		return nil, err
	}
	if s.access == nil {
		return nil, errors.New("provider: operator access store is not configured")
	}
	return s.access.ListOperatorAccess(ctx)
}

// ListAccessCustomers returns the roster the access editor may grant. It is
// deliberately separate from ListTenants: that normal operator view is
// delegation-filtered, while an administrator cannot assign a not-yet-granted
// customer if the selector hides it. Admin + current MFA is the boundary.
func (s *Service) ListAccessCustomers(ctx context.Context, actor Operator) ([]Tenant, error) {
	if err := s.requireAdminAccessRead(ctx, actor); err != nil {
		return nil, err
	}
	return s.store.ListTenants(ctx)
}

func (s *Service) requireAdminAccessRead(ctx context.Context, actor Operator) error {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return ErrUnlicensed
	}
	if err := s.requireOperator(actor); err != nil {
		return ErrForbidden
	}
	perms, err := s.permissionsFor(ctx, actor)
	if err != nil {
		return err
	}
	if !perms[PermOperatorsAdmin] {
		return ErrForbidden
	}
	return nil
}

func (s *Service) GrantDelegations(
	ctx context.Context,
	actor Operator,
	operatorID string,
	customerID string,
	operations []Operation,
	expiresAt time.Time,
) (OperatorAccess, error) {
	var out OperatorAccess
	err := s.withAuthorityFence(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.grantDelegationsFenced(ctx, actor, operatorID, customerID, operations, expiresAt)
		return err
	})
	if err != nil {
		return OperatorAccess{}, err
	}
	return out, nil
}

func (s *Service) grantDelegationsFenced(
	ctx context.Context,
	actor Operator,
	operatorID string,
	customerID string,
	operations []Operation,
	expiresAt time.Time,
) (OperatorAccess, error) {
	actorPerms, err := s.mutationPermissions(ctx, actor, PermOperatorsAdmin)
	if err != nil {
		return OperatorAccess{}, err
	}
	if s.access == nil {
		return OperatorAccess{}, errors.New("provider: operator access store is not configured")
	}
	operatorID, customerID = strings.TrimSpace(operatorID), strings.TrimSpace(customerID)
	if operatorID == "" || customerID == "" {
		return OperatorAccess{}, operatorInput(errors.New("provider: operator_id and customer_id are required"))
	}
	identity, err := s.access.ResolveOperator(ctx, operatorID)
	if err != nil {
		return OperatorAccess{}, err
	}
	if !identity.Active {
		return OperatorAccess{}, fmt.Errorf("%w: an inactive operator cannot receive authority", ErrForbidden)
	}
	if identity.ID == actor.ID {
		return OperatorAccess{}, ErrForbidden
	}
	if _, err := s.store.Tenant(ctx, customerID); err != nil {
		return OperatorAccess{}, err
	}
	operations, err = normalizeOperations(operations)
	if err != nil {
		return OperatorAccess{}, err
	}
	for _, operation := range operations {
		permission, known := delegationGrantPermission(operation)
		if !known || permission != "" && !actorPerms[permission] {
			return OperatorAccess{}, ErrForbidden
		}
	}
	now := s.clock().UTC()
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.UTC()
		if !expiresAt.After(now) {
			return OperatorAccess{}, operatorInput(errors.New("provider: delegation expiry must be in the future"))
		}
	}
	delegations := make([]DelegationMutation, 0, len(operations))
	for _, operation := range operations {
		delegations = append(delegations, DelegationMutation{
			OperatorID: identity.ID, CustomerID: customerID, Operation: operation,
			GrantedBy: actor.ID, Source: providerHTTPDelegationSource, ExpiresAt: expiresAt,
		})
	}
	// The grant IS an event in the customer's own history: the event is the
	// authority row, not a record beside it, so a grant whose record cannot be
	// written does not exist. Its reason names the operator, the delegated
	// operations (the customer sees them as roles) and who granted them.
	reason := delegationReason("granted", operations, identity.ID, actor.ID, expiresAt, "")
	if s.mutations == nil {
		return OperatorAccess{}, fmt.Errorf("%w: a delegation cannot be recorded in the customer's history, so it is refused", ErrForbidden)
	}
	if _, err := s.emit(ctx, EventDelegationGranted, customerID, AuthorityEvent{
		Delegations: delegations, EffectiveAt: now,
		Audit: AuditEvent{Type: EventDelegationGranted, TenantID: customerID,
			OperatorID: actor.ID, OperatorEmail: actor.Email, Subject: identity.ID, Reason: reason, At: now},
	}); err != nil {
		return OperatorAccess{}, err
	}
	return s.operatorAccess(ctx, identity.ID)
}

func (s *Service) RevokeDelegations(
	ctx context.Context,
	actor Operator,
	operatorID string,
	customerID string,
	operations []Operation,
	reason string,
) (OperatorAccess, error) {
	if err := s.requirePermission(ctx, actor, PermOperatorsAdmin); err != nil {
		return OperatorAccess{}, err
	}
	if s.access == nil {
		return OperatorAccess{}, errors.New("provider: operator access store is not configured")
	}
	operatorID, customerID = strings.TrimSpace(operatorID), strings.TrimSpace(customerID)
	if operatorID == "" || customerID == "" {
		return OperatorAccess{}, operatorInput(errors.New("provider: operator_id and customer_id are required"))
	}
	identity, err := s.access.ResolveOperator(ctx, operatorID)
	if err != nil {
		return OperatorAccess{}, err
	}
	if identity.ID == actor.ID {
		return OperatorAccess{}, ErrForbidden
	}
	operations, err = normalizeOperations(operations)
	if err != nil {
		return OperatorAccess{}, err
	}
	now := s.clock().UTC()
	delegations := make([]DelegationMutation, 0, len(operations))
	for _, operation := range operations {
		delegations = append(delegations, DelegationMutation{
			OperatorID: identity.ID, CustomerID: customerID, Operation: operation, Source: providerHTTPDelegationSource,
		})
	}
	if s.mutations == nil {
		return OperatorAccess{}, fmt.Errorf("%w: a revocation cannot be recorded in the customer's history, so it is refused", ErrForbidden)
	}
	if _, err := s.emit(ctx, EventDelegationRevoked, customerID, AuthorityEvent{
		Delegations: delegations, EffectiveAt: now,
		Audit: AuditEvent{Type: EventDelegationRevoked, TenantID: customerID,
			OperatorID: actor.ID, OperatorEmail: actor.Email, Subject: identity.ID,
			Reason: delegationReason("revoked", operations, identity.ID, actor.ID, time.Time{}, reason), At: now},
	}); err != nil {
		return OperatorAccess{}, err
	}
	return s.operatorAccess(ctx, identity.ID)
}

// SetOperatorRole changes the Provider privilege ceiling while preserving the
// IdP/SCIM identity source. OIDC/SAML still takes the LESSER of its signed role
// and this row on every request, so a console downgrade bites immediately and
// a console promotion cannot exceed what the IdP asserted.
func (s *Service) SetOperatorRole(ctx context.Context, actor Operator, operatorID string, role OperatorRole) (OperatorAccess, error) {
	// C0226: the operator row is read, its Active check evaluated and the role event
	// appended under one authority fence, so a SCIM deprovision that commits in between
	// cannot be undone by a stale whole-row snapshot.
	var out OperatorAccess
	err := s.withAuthorityFence(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.setOperatorRoleFenced(ctx, actor, operatorID, role)
		return err
	})
	if err != nil {
		return OperatorAccess{}, err
	}
	return out, nil
}

func (s *Service) setOperatorRoleFenced(ctx context.Context, actor Operator, operatorID string, role OperatorRole) (OperatorAccess, error) {
	actorPerms, err := s.mutationPermissions(ctx, actor, PermOperatorsAdmin)
	if err != nil {
		return OperatorAccess{}, err
	}
	if s.access == nil {
		return OperatorAccess{}, errors.New("provider: operator access store is not configured")
	}
	rolePerms, err := s.assignableRolePermissions(ctx, role)
	if err != nil {
		return OperatorAccess{}, err
	}
	for _, permission := range rolePerms {
		if !actorPerms[permission] {
			return OperatorAccess{}, ErrForbidden
		}
	}
	identity, err := s.access.ResolveOperator(ctx, strings.TrimSpace(operatorID))
	if err != nil {
		return OperatorAccess{}, err
	}
	if !identity.Active {
		return OperatorAccess{}, fmt.Errorf("%w: an inactive operator has no assignable role", ErrForbidden)
	}
	if identity.ID == actor.ID {
		return OperatorAccess{}, ErrForbidden
	}
	now := s.clock().UTC()
	identity.Role, identity.UpdatedAt = role, now
	if _, err := s.emit(ctx, EventOperatorUpserted, providerAuthorityTenant, AuthorityEvent{
		Operator: &identity, EffectiveAt: now,
		Audit: AuditEvent{Type: EventOperatorUpserted, TenantID: providerAuthorityTenant,
			OperatorID: actor.ID, OperatorEmail: actor.Email, Subject: identity.ID,
			Reason: "provider role changed to " + string(role), At: now},
	}); err != nil {
		return OperatorAccess{}, err
	}
	return s.operatorAccess(ctx, identity.ID)
}

// delegationReason is the customer-readable account of a delegation change:
// who changed whose access, to which operations, and until when.
func delegationReason(verb string, operations []Operation, operatorID, actorID string, expiresAt time.Time, why string) string {
	names := make([]string, 0, len(operations))
	for _, operation := range operations {
		names = append(names, string(operation))
	}
	out := fmt.Sprintf("%s %s on this tenant for operator %s, by %s", verb, strings.Join(names, ","), operatorID, actorID)
	if !expiresAt.IsZero() {
		out += "; expires " + expiresAt.UTC().Format(time.RFC3339)
	}
	if why = strings.TrimSpace(why); why != "" {
		out += "; reason: " + why
	}
	return out
}

func delegationGrantPermission(operation Operation) (Permission, bool) {
	switch operation {
	case OpRead:
		return "", true
	case OpProvision:
		return PermTenantsProvision, true
	case OpSuspend, OpResume, OpOffboard:
		return PermTenantsLifecycle, true
	case OpBreakGlass:
		return PermBreakGlassRequest, true
	default:
		return "", false
	}
}

func (s *Service) operatorAccess(ctx context.Context, operatorID string) (OperatorAccess, error) {
	rows, err := s.access.ListOperatorAccess(ctx)
	if err != nil {
		return OperatorAccess{}, err
	}
	for _, row := range rows {
		if row.Identity.ID == operatorID {
			return row, nil
		}
	}
	return OperatorAccess{}, ErrNotFound
}
