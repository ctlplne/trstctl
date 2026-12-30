// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

var errProviderHistory = errors.New("provider: cannot verify the operator's permission history")

// RMMActionGate rechecks the original request's durable authority. The
// service already checked MFA and the signed role ceiling when it accepted
// the request. Never infer an operator from an email address or run an older
// request lacking authenticated attribution.
func RMMActionGate(log *events.Log, access *PGAccessStore, requireDirectory bool) func(context.Context, events.Event) (bool, error) {
	roles := &Service{access: access}
	return func(ctx context.Context, e events.Event) (bool, error) {
		if log == nil || access == nil || access.store == nil {
			return false, nil
		}
		if e.Type != projections.EventRMMDeviceActionRequested || e.TenantID == "" || e.Sequence == 0 || e.Actor == nil || len(e.Actor.Roles) != 1 {
			return false, nil
		}
		id, hasID := strings.CutPrefix(e.Actor.Subject, "provider:")
		name, hasRole := strings.CutPrefix(e.Actor.Roles[0], "provider:")
		if !hasID || id == "" || !hasRole || name == "" {
			return false, nil
		}
		role := OperatorRole(name)
		identity, err := access.ResolveOperator(ctx, id)
		switch {
		case errors.Is(err, ErrNotFound):
			// OIDC without a directory can authenticate a built-in admin.
			if requireDirectory || role != OperatorAdmin {
				return false, nil
			}
		case errors.Is(err, ErrOperatorIdentityAmbiguous):
			return false, nil
		case err != nil:
			return false, err
		case !identity.Active || identity.ID != id || identity.Role != role:
			return false, nil
		}
		permissions, err := roles.assignableRolePermissions(ctx, role)
		if errors.Is(err, ErrRoleUnknown) {
			return false, nil
		}
		if err != nil || !slices.Contains(permissions, PermRMMWrite) {
			return false, err
		}
		// Neither a re-assignment nor a rewritten role should revive an action
		// after the operator lost the permission that authorized it.
		head, err := log.LastSequence(ctx)
		if err != nil || head < e.Sequence {
			return false, errProviderHistory
		}
		if head > e.Sequence {
			allowed := true
			kinds := []string{EventRoleUpserted, EventRoleDeleted, EventOperatorUpserted, EventOperatorRoleRevoked, EventOperatorOffboarded}
			err = log.ReplayTenantIndexedTypesThrough(ctx, providerAuthorityTenant, e.Sequence+1, head, kinds, func(change events.Event) error {
				var state AuthorityEvent
				if json.Unmarshal(change.Data, &state) != nil {
					return errProviderHistory
				}
				if op := state.Operator; op != nil && op.ID == id && (!op.Active || op.Role != role) {
					allowed = false
				}
				if r := state.Role; r != nil && r.Name == name && (change.Type == EventRoleDeleted || !slices.Contains(r.Permissions, PermRMMWrite)) {
					allowed = false
				}
				return nil
			})
			if err != nil || !allowed {
				return false, err
			}
		}
		// The grant must still be active and predate the original request.
		// Compare event order, since a regrant can come from a slower clock.
		var granted bool
		err = access.store.WithTenant(ctx, providerAuthorityTenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT EXISTS (
                SELECT 1 FROM provider_operator_delegations d
                  JOIN provider_operator_grant_episodes g
                  ON g.tenant_id=d.tenant_id AND g.operator_id=d.operator_id
                 AND g.customer_tenant_id=d.customer_tenant_id AND g.operation=d.operation
                  JOIN provider_authority_projection_receipts r
                  ON r.tenant_id=g.tenant_id AND r.event_id=g.grant_event_id
                WHERE d.tenant_id=$1 AND d.operator_id=$2 AND d.customer_tenant_id=$3 AND d.operation=$4
                  AND d.revoked_at IS NULL AND (d.expires_at IS NULL OR d.expires_at>now())
                  AND g.revoked_at IS NULL AND r.event_sequence < $5)`,
				providerAuthorityTenant, id, e.TenantID, string(OpProvision), e.Sequence).Scan(&granted)
		})
		return granted, err
	}
}
