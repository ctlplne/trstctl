// SPDX-License-Identifier: BUSL-1.1
package api

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// OpenWindowsLocalRotationCredentials is the one-purpose broker behind the
// certificate/host/current-claim/single-use redemption gate. It opens only this
// command's two sealed generations and cannot resolve arbitrary secret refs.
func (a *API) OpenWindowsLocalRotationCredentials(ctx context.Context, tenantID string, i hostaccounts.RotationIntent, jobID int64, attempt int) ([]byte, []byte, error) {
	if a.secrets == nil || i.TenantID != tenantID || i.Validate() != nil {
		return nil, nil, errors.New("native credential authority is invalid")
	}
	v, cmd, e := projections.CanonicalWindowsLocalRotation(ctx, a.store, a.log, tenantID, i.RotationID)
	if e != nil {
		return nil, nil, e
	}
	if v.Intent != i || !store.WindowsLocalGenerationPending(i, cmd.Phase) || v.Observation != nil && (v.Observation.Report.Status == "succeeded" || v.Observation.Report.Status == "not_applied") {
		return nil, nil, errors.New("native credential generation is no longer pending")
	}
	if v.OutboxID == nil || *v.OutboxID != jobID || attempt <= 0 {
		return nil, nil, errors.New("native credential delivery differs")
	}
	// C0543: a result is retained under the reference-derived ID, or under the
	// raw-row ID an older release derived.
	_, found, err := a.log.EventByID(ctx, hostaccounts.RotationObservationSourceIDRef(tenantID, projections.EventOutboxRef(tenantID, jobID), attempt))
	if err == nil && !found {
		_, found, err = a.log.EventByID(ctx, hostaccounts.RotationObservationSourceID(tenantID, jobID, attempt))
	}
	if err != nil {
		return nil, nil, err
	} else if found {
		return nil, nil, errors.New("native attempt already has retained report evidence; project it before further work")
	}
	provider, _, e := a.staticRotationProvider(tenantID, cmd.Provider, cmd.Key)
	if e != nil {
		return nil, nil, e
	}
	if _, ok := provider.(dynsecret.PreparedHostStaticRotationProvider); !ok {
		return nil, nil, errors.New("native credential provider changed")
	}
	if _, e = boundStaticPreparation(provider, cmd); e != nil {
		return nil, nil, e
	}
	raw, e := a.secrets.open(ctx, tenantID, cmd.SealedPreparation, staticRotationAAD(tenantID, cmd.ID, "prepared"))
	if e != nil {
		return nil, nil, e
	}
	held, e := secret.NewFrom(raw)
	secret.Wipe(raw)
	if e != nil {
		return nil, nil, e
	}
	defer held.Destroy()
	preparation, e := hostaccounts.DecodeRotationPreparation(held.Bytes())
	if e != nil {
		return nil, nil, e
	}
	defer secret.Wipe(preparation.Credential.Password)
	expected := preparation.Intent
	if i.ForwardReceiptID != "" {
		expected, e = hostaccounts.NewRestoreIntent(preparation.Intent, i.ForwardReceiptID)
		if e != nil {
			return nil, nil, e
		}
		publication, e := a.staticRotationPublicationState(ctx, cmd, "rollback")
		if e != nil {
			return nil, nil, e
		}
		if !publication.pending || publication.committed {
			return nil, nil, errors.New("native restore no longer owns the pending rollback version")
		}
	}
	if expected != i || preparation.ProviderBinding != cmd.ProviderBinding || preparation.Role != cmd.Key {
		return nil, nil, errors.New("native sealed generation differs")
	}
	raw, e = a.secrets.open(ctx, tenantID, cmd.SealedOld, staticRotationAAD(tenantID, cmd.ID, "old"))
	if e != nil {
		return nil, nil, e
	}
	oldHeld, e := secret.NewFrom(raw)
	secret.Wipe(raw)
	if e != nil {
		return nil, nil, e
	}
	defer oldHeld.Destroy()
	old, e := hostaccounts.DecodeLocalCredential(oldHeld.Bytes(), i)
	if e != nil {
		return nil, nil, e
	}
	// Ownership transfers to the resolver, which immediately locks these buffers.
	next := append([]byte(nil), preparation.Credential.Password...)
	if i.ForwardReceiptID != "" {
		return next, old.Password, nil
	}
	return old.Password, next, nil
}

var errWindowsRestoreNotApplied = errors.New("host proved that the predecessor was not restored")

func (a *API) provenWindowsForward(ctx context.Context, cmd store.SecretStaticRotationCommand) (store.WindowsLocalRotation, error) {
	forward, source, err := projections.CanonicalWindowsLocalRotation(ctx, a.store, a.log, cmd.TenantID, cmd.ID)
	if err != nil {
		return forward, err
	}
	if forward.Intent.ForwardReceiptID != "" || source.ProviderBinding != cmd.ProviderBinding || source.TenantEpoch != cmd.TenantEpoch || forward.Observation == nil || forward.Observation.Report.Status != "succeeded" || forward.Observation.Report.Proof == nil {
		return forward, orchestrator.DeferDelivery(errors.New("awaiting enrolled host confirmation of the forward password change"))
	}
	return forward, nil
}

// Only the static worker holding this command's rollback publication can
// request reversal. An authenticated report is required before it publishes
// the predecessor as a new vault version.
func (a *API) restoreWindowsHostBeforePublication(ctx context.Context, cmd store.SecretStaticRotationCommand) error {
	forward, err := a.provenWindowsForward(ctx, cmd)
	if err != nil {
		return err
	}
	i, err := hostaccounts.NewRestoreIntent(forward.Intent, forward.ObservedEventID)
	if err != nil {
		return err
	}
	publication, err := a.staticRotationPublicationState(ctx, cmd, "rollback")
	if err != nil {
		return err
	}
	if !publication.pending || publication.committed {
		return errors.New("native restore requires its pending rollback publication")
	}
	source := projections.WindowsLocalRestoreQueued{TenantEpoch: cmd.TenantEpoch, Intent: i}
	if err := a.appendDependentRuntimeSource(ctx, cmd.TenantID, i.RotationID, projections.EventWindowsLocalRestoreQueued, 1, time.Now().UTC(), source); err != nil {
		return err
	}
	inverse, _, err := projections.CanonicalWindowsLocalRotation(ctx, a.store, a.log, cmd.TenantID, i.RotationID)
	if err != nil {
		return err
	}
	if inverse.Intent != i {
		return store.ErrIdempotencyConflict
	}
	if inverse.Observation != nil {
		if inverse.Observation.Report.Status == "succeeded" && inverse.Observation.Report.Proof != nil {
			return nil
		}
		if inverse.Observation.Report.Status == "not_applied" {
			return errWindowsRestoreNotApplied
		}
	} else {
		// Incremental projection may already have acknowledged this event
		// before its operational queue row was lost. Repair only the exact
		// delivery verified against the retained event. The store checks
		// the phase and any concurrently received report under its lock.
		if err := a.store.WithTenant(ctx, cmd.TenantID, func(tx pgx.Tx) error {
			return a.store.ApplyWindowsLocalRestoreQueuedTx(ctx, tx, cmd.TenantID, inverse.PreparedEventID, cmd.TenantEpoch, i, inverse.PreparedAt)
		}); err != nil {
			return err
		}
	}
	return orchestrator.DeferDelivery(errors.New("awaiting the enrolled host's signed proof that the predecessor signs in and its successor is refused"))
}
