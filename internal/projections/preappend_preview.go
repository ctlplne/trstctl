// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

type preappendPreviewContextKey struct{}

// PreviewTx runs the core read-model projection on a savepoint of the command's
// own tenant transaction. It always rolls back that savepoint, so a rejected
// candidate cannot reach the event log and a successful preview changes no
// read state. The ordinary apply still runs after the source append.
func (p *Projector) PreviewTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 {
		return errors.New("projections: incomplete preappend candidate")
	}
	preview, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	applyErr := p.ApplyTx(context.WithValue(ctx, preappendPreviewContextKey{}, true), preview, candidate)
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return errors.Join(applyErr, preview.Rollback(rollbackCtx))
}

// PreviewProtectedCoreTx checks the protected core event and its transactional
// extensions in one savepoint. Neither read-model writes nor protected data
// digests survive the preview; ordered replay still applies the published event.
func (p *Projector) PreviewProtectedCoreTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 ||
		!ProtectedCoreEvent(candidate) {
		return errors.New("projections: incomplete protected preappend candidate")
	}
	preview, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	previewCtx := context.WithValue(ctx, preappendPreviewContextKey{}, true)
	applyErr := p.ApplyTx(previewCtx, preview, candidate)
	if applyErr == nil {
		applyErr = p.previewTransactionalExtensionsTx(previewCtx, preview, candidate)
	}
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return errors.Join(applyErr, preview.Rollback(rollbackCtx))
}

// PreviewTenantRegistrationTx validates a registration against the current
// tenant lifecycle and its transactional extensions. The savepoint keeps the
// command's existing post-append lifecycle projection as the only committed
// writer.
func (p *Projector) PreviewTenantRegistrationTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 ||
		candidate.Type != EventTenantRegistered {
		return errors.New("projections: incomplete tenant registration preview")
	}
	preview, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	applyErr := p.ApplyTenantLifecycleTx(context.WithValue(ctx, preappendPreviewContextKey{}, true), preview, candidate)
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return errors.Join(applyErr, preview.Rollback(rollbackCtx))
}
