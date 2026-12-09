// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func (o *Orchestrator) SetLocalSigninPolicy(ctx context.Context, tenantID string, enabled bool, sources []string, admit store.TenantMemberAdmission) error {
	if admit == nil {
		return errors.New("local sign-in policy requires browser admission")
	}
	return o.setLocalSigninPolicy(ctx, tenantID, enabled, sources, admit)
}

// EnableHostLocalSignin is the custody-based recovery path when browser
// administrators cannot reach their identity provider.
func (o *Orchestrator) EnableHostLocalSignin(ctx context.Context, tenantID string) error {
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: eventspec.LocalRecoveryActor})
	return o.setLocalSigninPolicy(ctx, tenantID, true, nil, nil)
}

func (o *Orchestrator) setLocalSigninPolicy(ctx context.Context, tenantID string, enabled bool, sources []string, admit store.TenantMemberAdmission) error {
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" {
		return errors.New("local sign-in policy requires an authenticated actor")
	}
	raw, err := json.Marshal(projections.LocalSigninPolicySet{Enabled: &enabled})
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		current, err := o.store.LockLocalSigninSettingTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if !enabled {
			if err := o.store.CheckLocalSigninBackupAdminTx(ctx, tx, tenantID, actor.Subject, sources); err != nil {
				return err
			}
		}
		if admit != nil {
			// Disabling already holds both subject locks in sorted order.
			if enabled {
				if err := o.store.LockTenantMemberSubjectTx(ctx, tx, tenantID, actor.Subject); err != nil {
					return err
				}
			}
			if err := admit(ctx, tx, tenantID, actor.Subject); err != nil {
				return err
			}
		}
		if current == enabled {
			return nil
		}
		var saved events.Event
		return o.emitPreparedTx(ctx, tx, events.Event{TenantID: tenantID, Type: projections.EventLocalSigninPolicySet, Data: raw}, false, &saved)
	})
}
