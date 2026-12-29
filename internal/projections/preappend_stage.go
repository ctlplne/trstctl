// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// ErrProjectionAdmissionUnavailable means an attached read model cannot join
// the producer's rollback-safe admission preview.
var ErrProjectionAdmissionUnavailable = errors.New("projections: attached read model cannot be previewed before append")

// StagePreappendTx applies the core projection in a transaction that must
// publish the exact event before it commits. The staged receipt lets the
// command path and ordered replay recognize that committed projection.
func (p *Projector) StagePreappendTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 || candidate.Time.IsZero() {
		return errors.New("projections: incomplete staged event")
	}
	if events.SealedBearingEvent(candidate) {
		return errors.New("projections: protected event requires a keyed staged receipt")
	}
	return p.stagePreappendTx(ctx, tx, candidate)
}

// ProtectedStagingReady reports whether this projector can bind a protected
// core projection to the deployment's purpose-bound receipt key.
func (p *Projector) ProtectedStagingReady() bool {
	return p != nil && p.protectedStagedDigest != nil
}

// StageProtectedPreappendTx stages a protected core read-model change and keyed
// exact-event receipt in the producer's transaction before publication.
func (p *Projector) StageProtectedPreappendTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 || candidate.Time.IsZero() ||
		!ProtectedCoreEvent(candidate) || !p.ProtectedStagingReady() {
		return errors.New("projections: protected staged event requires a keyed receipt")
	}
	return p.stagePreappendTx(ctx, tx, candidate)
}

func (p *Projector) stagePreappendTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if err := p.ValidatePreappendExtensions(); err != nil {
		return err
	}
	previewCtx := context.WithValue(ctx, preappendPreviewContextKey{}, true)
	// The candidate's certificate order closes with its receipt, one round trip
	// fewer, unless an extension's preview has to run between them.
	stageCtx, order := store.WithStagedCertificateOrder(previewCtx)
	if err := p.ApplyTx(stageCtx, tx, candidate); err != nil {
		return err
	}
	if len(p.eventProjections) > 0 {
		if err := order.LeaveTx(ctx, tx); err != nil {
			return err
		}
	}
	if err := p.previewTransactionalExtensionsTx(previewCtx, tx, candidate); err != nil {
		return err
	}
	digest, err := p.stagedProjectionEventDigest(candidate)
	if err != nil {
		return err
	}
	defer secret.Wipe(digest)
	return p.store.RecordStagedProjectionEventReceiptTx(stageCtx, tx,
		candidate.TenantID, candidate.ID, candidate.Sequence, digest)
}

func (p *Projector) stagedProjectionEventDigest(event events.Event) ([]byte, error) {
	digest, err := stagedProjectionEventDigest(event)
	if err != nil || !events.SealedBearingEvent(event) {
		return digest, err
	}
	defer secret.Wipe(digest)
	if !p.ProtectedStagingReady() {
		return nil, errors.New("projections: protected staged receipt key is unavailable")
	}
	keyed, err := p.protectedStagedDigest(digest)
	if err != nil {
		return nil, err
	}
	if len(keyed) != 32 {
		secret.Wipe(keyed)
		return nil, errors.New("projections: protected staged receipt has invalid length")
	}
	return keyed, nil
}

// PreviewTransactionalExtensionsTx validates an extension-only candidate in
// the producer's tenant transaction. It records no core receipt, so an event
// type added to a future core projector can still build its read model.
func (p *Projector) PreviewTransactionalExtensionsTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if p == nil || tx == nil || candidate.ID == "" || candidate.Sequence == 0 || candidate.Time.IsZero() ||
		!OrdinaryExtensionCandidate(candidate) {
		return errors.New("projections: incomplete extension preappend candidate")
	}
	return p.previewTransactionalExtensionsTx(context.WithValue(ctx, preappendPreviewContextKey{}, true), tx, candidate)
}

// ValidatePreappendExtensions refuses an attached read model that cannot join
// the producer's rollback-safe preview. An unchecked Apply could fail only
// after the event has become immutable.
func (p *Projector) ValidatePreappendExtensions() error {
	if p == nil {
		return ErrProjectionAdmissionUnavailable
	}
	for _, extension := range p.eventProjections {
		if _, ok := extension.(TransactionalEventProjection); ok {
			continue
		}
		if _, ok := extension.(PreappendTransactionalEventProjection); ok {
			continue
		}
		if _, ok := extension.(PreappendValidatingEventProjection); !ok {
			return fmt.Errorf("%w: %s", ErrProjectionAdmissionUnavailable, extension.Name())
		}
	}
	return nil
}

// A savepoint lets each transactional extension validate against the producer's
// tenant rows while leaving derived writes for ordered projection after append.
func (p *Projector) previewTransactionalExtensionsTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if err := p.ValidatePreappendExtensions(); err != nil {
		return err
	}
	type stagedExtension struct {
		name  string
		apply func(context.Context, pgx.Tx, events.Event) error
	}
	var transactional []stagedExtension
	for _, extension := range p.eventProjections {
		if projection, ok := extension.(TransactionalEventProjection); ok {
			transactional = append(transactional, stagedExtension{extension.Name(), projection.ApplyTx})
			continue
		}
		if projection, ok := extension.(PreappendTransactionalEventProjection); ok {
			transactional = append(transactional, stagedExtension{extension.Name(), projection.PreviewTx})
			continue
		}
		if err := extension.(PreappendValidatingEventProjection).Validate(ctx, candidate); err != nil {
			return fmt.Errorf("projections: validate extension %s: %w", extension.Name(), err)
		}
	}
	if len(transactional) == 0 {
		return nil
	}
	preview, err := tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("projections: start extension validation: %w", err)
	}
	for _, extension := range transactional {
		if err := extension.apply(ctx, preview, candidate); err != nil {
			return errors.Join(fmt.Errorf("projections: validate extension %s: %w", extension.name, err), preview.Rollback(ctx))
		}
	}
	if err := preview.Rollback(ctx); err != nil {
		return fmt.Errorf("projections: roll back extension validation: %w", err)
	}
	return nil
}

// This digest binds the projection's readable event fields. Source protection
// changes the stored envelope, not the event that the projector receives.
func stagedProjectionEventDigest(event events.Event) ([]byte, error) {
	wire, err := json.Marshal(struct {
		ID, Type, TenantID string
		Sequence           uint64
		Time               int64
		SchemaVersion      int
		Data               []byte
		Actor              *events.Actor
	}{event.ID, event.Type, event.TenantID, event.Sequence, event.Time.UnixNano(),
		event.SchemaVersion, event.Data, event.Actor})
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(wire)
	return crypto.SHA256Sum(wire), nil
}
