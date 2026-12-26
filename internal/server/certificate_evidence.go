// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// replayCertificateEvidence applies, in source order, the tenant's events of
// these types that can be evidence for one of the public fingerprints: the ones
// the completion receipts name up to the verified point, then every event above
// it. It reads the whole history instead while a receipt is unfilled.
//
// complete is false when the tenant may hold responder mints that no receipt
// names: a caller that found nothing must then read the history.
//
// One history grant pins the source generation across the receipts, the head
// and the reads. A certificate recorded by another replica before the head is
// considered; later appends belong to the next retry.
func replayCertificateEvidence(ctx context.Context, st *store.Store, log *events.Log, tenantID string,
	fingerprints, types []string, apply func(events.Event) error,
) (complete bool, err error) {
	if st == nil {
		return true, replayTenantTypes(ctx, log, tenantID, types, apply)
	}
	err = log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		coverage, err := st.CertificateReceiptCoverage(readCtx, tenantID)
		if err != nil {
			return err
		}
		if coverage.Unfilled {
			complete = true
			return replayTenantTypes(readCtx, log, tenantID, types, apply)
		}
		complete = coverage.ResponderHistoryKnown
		positions, err := st.CertificateEvidencePositions(readCtx, tenantID, fingerprints, coverage.VerifiedThrough)
		if err != nil {
			return err
		}
		for _, position := range positions {
			event, found, err := log.EventAtSequence(readCtx, position.Sequence)
			if err != nil {
				return err
			}
			if !found {
				continue // retention removed it; a read of the history would not see it either
			}
			if event.ID != position.EventID {
				return errors.New("server: certificate receipt names another event than the log holds")
			}
			if event.TenantID != tenantID || !slices.Contains(types, event.Type) {
				continue
			}
			if err := apply(event); err != nil {
				return err
			}
		}
		head, err := log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		if coverage.VerifiedThrough >= head {
			return nil
		}
		return replayTenantTail(readCtx, log, tenantID, coverage.VerifiedThrough+1, head, types, apply)
	})
	return complete, err
}

func replayTenantTypes(ctx context.Context, log *events.Log, tenantID string, types []string, apply func(events.Event) error) error {
	return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		return replayTenantTail(readCtx, log, tenantID, 1, head, types, apply)
	})
}

// replayTenantTail reads through the tenant index, so that the cost follows this
// tenant's events of these types and not what every other tenant appended. An
// index that trails the head catches up a page per call and reports it before it
// hands out any event.
func replayTenantTail(ctx context.Context, log *events.Log, tenantID string, from, through uint64,
	types []string, apply func(events.Event) error,
) error {
	for {
		err := log.ReplayTenantIndexedTypesThrough(ctx, tenantID, from, through, types, apply)
		if !errors.Is(err, events.ErrTenantIndexBehind) || ctx.Err() != nil {
			return err
		}
	}
}

// ledgerMint is the mint event the CA ledger binds a serial to. A row from
// before the ledger kept the event names none; the caller then reads history.
func (s *Server) ledgerMint(ctx context.Context, tenantID, caID, serial, eventType string) (events.Event, bool, error) {
	var mint store.IssuedCertMint
	var found bool
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
		mint, found, err = s.store.IssuedCertEventTx(ctx, tx, tenantID, caID, serial)
		return err
	})
	if err != nil || !found || mint.EventID == "" || mint.EventType != eventType {
		return events.Event{}, false, err
	}
	event, found, err := s.log.EventByID(ctx, mint.EventID)
	if err != nil || !found || event.TenantID != tenantID || event.Type != eventType {
		return events.Event{}, false, err
	}
	return event, true, nil
}
