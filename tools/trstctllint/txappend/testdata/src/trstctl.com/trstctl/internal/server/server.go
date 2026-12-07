package server

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

type svc struct {
	store *store.Store
	log   *events.Log
}

// emit reaches Append, so calling it under a plain transaction is the same defect.
func (s *svc) emit(ctx context.Context, typ string) error { // want emit:"reaches an event append"
	_, err := s.log.Append(ctx, events.Event{Type: typ})
	return err
}

func (s *svc) plainDirect(ctx context.Context) error { // want plainDirect:"reaches an event append"
	return s.store.WithTenant(ctx, "t", func(tx pgx.Tx) error {
		_, err := s.log.Append(ctx, events.Event{}) // want `appends an event inside a plain SQL transaction callback`
		return err
	})
}

func (s *svc) plainWrapped(ctx context.Context) error { // want plainWrapped:"reaches an event append"
	return s.store.WithTenant(ctx, "t", func(tx pgx.Tx) error {
		return s.emit(ctx, "x") // want `emit appends an event inside a plain SQL transaction callback`
	})
}

func (s *svc) boundOK(ctx context.Context) error { // want boundOK:"reaches an event append"
	return s.store.WithTenantEvent(ctx, "t", func(ctx context.Context, tx pgx.Tx) error {
		if err := s.emit(ctx, "x"); err != nil {
			return err
		}
		_, err := s.log.Append(ctx, events.Event{})
		return err
	})
}

func (s *svc) boundButOuterContext(outer context.Context) error { // want boundButOuterContext:"reaches an event append"
	return s.store.WithTenantEvent(outer, "t", func(ctx context.Context, tx pgx.Tx) error {
		_, err := s.log.Append(outer, events.Event{}) // want `declared outside the event-transaction callback`
		return err
	})
}

func (s *svc) outsideAnyTransaction(ctx context.Context) error { // want outsideAnyTransaction:"reaches an event append"
	_, err := s.log.Append(ctx, events.Event{})
	return err
}

func (s *svc) readOnlyPlainTx(ctx context.Context) error {
	return s.store.WithTenant(ctx, "t", func(tx pgx.Tx) error {
		return tx.Commit()
	})
}

// A barrier helper opened the transaction; the context from BindTenantEventTx
// carries it into the append.
func (s *svc) boundByBindOK(ctx context.Context) error { // want boundByBindOK:"reaches an event append"
	return s.store.WithTenant(ctx, "t", func(tx pgx.Tx) error {
		eventCtx, release := s.store.BindTenantEventTx(ctx, "t", tx)
		defer release()
		_, err := s.log.Append(eventCtx, events.Event{})
		return err
	})
}
