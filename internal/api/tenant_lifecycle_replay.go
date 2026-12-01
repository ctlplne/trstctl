// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type tenantLifecycleReplayScope struct {
	first          uint64
	registrationID string
}

var errTenantLifecycleReplayChanged = errors.New("api: tenant registration changed during event projection read")

// withTenantLifecycleReplay binds a request projection and its memo entry to
// the currently registered tenant lifetime. The second authority check refuses
// a result if offboarding and re-registration crossed the read.
func withTenantLifecycleReplay(ctx context.Context, log *events.Log, st *store.Store,
	tenantID string, read func(context.Context, tenantLifecycleReplayScope) error,
) error {
	if log == nil || read == nil {
		return errors.New("api: tenant lifecycle replay source is incomplete")
	}
	return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		if st == nil {
			// API-only fixture assemblies have no live tenant registry.
			return read(readCtx, tenantLifecycleReplayScope{first: 1})
		}
		before, err := orchestrator.ResolveLiveTenantRegistrationAuthority(readCtx, log, st, tenantID)
		if err != nil {
			return err
		}
		if before.EventSequence == ^uint64(0) {
			return errTenantLifecycleReplayChanged
		}
		scope := tenantLifecycleReplayScope{
			first: before.EventSequence + 1, registrationID: before.EventID,
		}
		if err := read(readCtx, scope); err != nil {
			return err
		}
		after, err := orchestrator.ResolveLiveTenantRegistrationAuthority(readCtx, log, st, tenantID)
		if err != nil {
			return err
		}
		if before != after {
			return errTenantLifecycleReplayChanged
		}
		return nil
	})
}
