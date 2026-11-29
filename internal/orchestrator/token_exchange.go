// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// RecordTokenExchangeAdmitted serializes method and member admission with the
// replay record and the audited source event on one tenant transaction.
func (o *Orchestrator) RecordTokenExchangeAdmitted(ctx context.Context, tenantID, method, principal,
	keyDigest string, keyExpiry time.Time, limit, maxUses int, exchanged projections.TokenExchanged) (bool, error) {
	if exchanged.Method != method || exchanged.Principal != principal {
		return false, errors.New("orchestrator: token exchange admission differs from its audit event")
	}
	payload, err := json.Marshal(exchanged)
	if err != nil {
		return false, err
	}
	fenced, release, err := o.beginTenantCommand(ctx, tenantID)
	if err != nil {
		return false, err
	}
	defer release()
	allowed := false
	err = o.store.WithMachineAuthMethodAdmissionEventTx(events.ContextWithoutActor(fenced), tenantID, method, principal,
		func(eventCtx context.Context, tx pgx.Tx) error {
			var useErr error
			allowed, useErr = o.store.UseMachineCredentialTx(eventCtx, tx, tenantID, method,
				keyDigest, keyExpiry, limit, maxUses)
			if useErr != nil || !allowed {
				return useErr
			}
			var recorded events.Event
			return o.emitPreparedTx(eventCtx, tx, events.Event{
				Type: projections.EventTokenExchanged, TenantID: tenantID, Data: payload,
			}, false, &recorded)
		})
	return allowed, err
}
