// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

type tenantCommandService struct {
	work  tenancy.ServiceWork
	check tenancy.ServiceCheck
}

// withTenantCommand holds restore, key-state, tenant and history admission
// across the command. Each step appends and projects in its own fenced
// transaction. A later failure leaves earlier committed steps available to a retry.
func (o *Orchestrator) withTenantCommand(ctx context.Context, tenantID string, steps ...func(context.Context, pgx.Tx) error) error {
	return o.store.WithRestoreIngressSession(ctx, func(session context.Context) error {
		return o.store.WithGlobalKeyStateAdmission(session, store.KeyStateShared, func(admitted context.Context) error {
			fenced, release, err := o.beginTenantCommand(admitted, tenantID)
			if err != nil {
				return err
			}
			defer release()
			run := func(history context.Context) error {
				for _, step := range steps {
					err := o.store.WithTenantEvent(history, tenantID, func(eventCtx context.Context, tx pgx.Tx) error {
						owned, err := o.store.BindKeyStateOwnerTx(eventCtx, tx, tenantID, store.KeyStateShared)
						if err != nil {
							return err
						}
						return step(owned, tx)
					})
					if err != nil {
						return err
					}
				}
				return nil
			}
			if o.log == nil {
				return run(fenced)
			}
			return o.log.WithHistoryRead(fenced, run)
		})
	})
}

// WithTenantCommandService supplies the served command writer's admission and
// operation lifetime. It also covers background callers that bypass the HTTP
// middleware. Standalone recovery orchestrators retain their explicit scope.
func WithTenantCommandService(work tenancy.ServiceWork, check tenancy.ServiceCheck) OrchestratorOption {
	return func(o *Orchestrator) {
		o.tenantCommandService = &tenantCommandService{work: work, check: check}
	}
}

func (o *Orchestrator) beginTenantCommand(ctx context.Context, tenantID string) (context.Context, func(), error) {
	service := o.tenantCommandService
	if service == nil {
		return ctx, func() {}, nil
	}
	if service.work == nil || service.check == nil {
		return ctx, nil, errors.New("orchestrator: tenant command admission is incomplete")
	}
	fenced, release, err := service.work.Begin(ctx, tenantID)
	if err != nil {
		return ctx, nil, err
	}
	if err := service.check.Check(fenced, tenantID); err != nil {
		release()
		return ctx, nil, err
	}
	return fenced, release, nil
}
