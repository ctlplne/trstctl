// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// QuarantineReview says what a start did about one stopped organization.
type QuarantineReview struct {
	store.ProjectionTenantQuarantine
	Lifted bool
	// Applied counts the skipped records that were applied when the quarantine ended.
	Applied int
	// Cause is why the organization stays stopped.
	Cause error
}

// LiftReadableQuarantines ends every quarantine for an unknown record version that this
// program can read: a newer program wrote the record and an older one stopped at it. For
// each such organization alone, it applies the records from that one on, in order, and
// removes the marker in the same transaction. Key and custody records were applied during
// the quarantine and are not applied again. An organization whose records still cannot be
// applied stays stopped, and no other organization is read or changed.
func (p *Projector) LiftReadableQuarantines(ctx context.Context, log *events.Log) ([]QuarantineReview, error) {
	stopped, err := p.store.ListProjectionTenantQuarantines(ctx)
	if err != nil {
		return nil, err
	}
	var reviews []QuarantineReview
	for _, marker := range stopped {
		if marker.ReasonCode == QuarantineUnknownSchema {
			reviews = append(reviews, QuarantineReview{ProjectionTenantQuarantine: marker})
		}
	}
	if len(reviews) == 0 {
		return nil, nil
	}
	err = p.store.WithRestoreCatchUpAdmission(ctx, func(admitted context.Context) error {
		return p.store.WithGlobalKeyStateAdmission(admitted, store.KeyStateShared, func(keyed context.Context) error {
			return p.store.WithPrivacyReadModelReplacementBarrier(keyed, func(barred context.Context) error {
				return p.store.WithProjectionLock(barred, func(locked context.Context) error {
					return p.withErasedHistory(locked, log, func(read context.Context) error {
						return log.WithHistoryRead(read, func(read context.Context) error {
							for i := range reviews {
								p.liftQuarantine(read, log, &reviews[i])
								if err := read.Err(); err != nil {
									return err
								}
							}
							return nil
						})
					})
				})
			})
		})
	})
	return reviews, err
}

// liftQuarantine judges one organization. Every failure keeps its marker: a start does
// not fail because of one organization.
func (p *Projector) liftQuarantine(ctx context.Context, log *events.Log, review *QuarantineReview) {
	applied := 0
	err := p.store.WithTenantProjection(ctx, review.TenantID, func(tx pgx.Tx) error {
		sequence, reason, found, err := p.store.ProjectionTenantQuarantineMarkerTx(ctx, tx, review.TenantID)
		if err != nil || !found || reason != QuarantineUnknownSchema || sequence != review.FailedSequence {
			return errors.Join(err, errors.New("projections: the quarantine changed while it was read"))
		}
		owned, err := p.store.BindKeyStateOwnerTx(ctx, tx, review.TenantID, store.KeyStateShared)
		if err != nil {
			return err
		}
		head, err := projectionHistoryHead(owned, log)
		if err != nil {
			return err
		}
		resolved := newTenantPoisonQuarantine(p.store)
		if err := resolved.loadResolutions(owned, log, head); err != nil {
			return err
		}
		judged := false
		if err := log.ReplayTenantThrough(owned, review.TenantID, sequence, head, projectionHistoryVisit(owned, log, func(e events.Event) error {
			if !judged {
				if e.Sequence != sequence {
					return fmt.Errorf("projections: record %d is no longer in the history", sequence)
				}
				if err := p.readsRecordTx(owned, tx, e); err != nil {
					return err
				}
				judged = true
			}
			if isKeyStateMutationEventType(e.Type) || resolved.resolutionSkips(e) {
				return nil
			}
			applied++
			if err := p.applyOnTx(owned, tx, e); err != nil {
				return fmt.Errorf("projections: apply %s at record %d: %w", e.Type, e.Sequence, err)
			}
			return nil
		})); err != nil {
			return err
		}
		if !judged {
			return fmt.Errorf("projections: record %d is no longer in the history", sequence)
		}
		return p.store.DeleteProjectionTenantQuarantineTx(owned, tx, review.TenantID)
	})
	if err != nil {
		review.Cause = err
		return
	}
	review.Lifted, review.Applied = true, applied
}

// readsRecordTx reports whether this program can read the record that stopped an
// organization: by the projector's version table, and by each attached projection, whose
// attempt is rolled back because it rebuilds its view from the history afterwards.
func (p *Projector) readsRecordTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if err := ValidateSchemaVersion(e); err != nil {
		return err
	}
	for _, extension := range p.eventProjections {
		transactional, ok := extension.(TransactionalEventProjection)
		if !ok {
			continue
		}
		attempt, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		err = transactional.ApplyTx(ctx, attempt, e)
		if rollbackErr := attempt.Rollback(ctx); err != nil || rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
	}
	return nil
}
