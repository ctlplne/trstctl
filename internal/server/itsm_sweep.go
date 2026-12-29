// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// ticketReadInterval is how long after its last change a ticket is read again; ticketSweepBatch bounds one tenant's work in a sweep.
const (
	ticketReadInterval = time.Hour
	ticketSweepBatch   = 100
)

// runTicketSweepAt closes the channel tickets whose case is over and queues a read of
// the open tickets whose state is old.
func (s *Server) runTicketSweepAt(ctx context.Context, now time.Time) error {
	if s.store == nil || s.outbox == nil || s.orch == nil {
		return nil
	}
	tenants, err := s.store.TenantsWithITSMTickets(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "ticket upkeep")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		if err := s.sweepTenantTickets(ctx, tenant, now); err != nil {
			if tenantErr := s.lifecycleTenantError("ticket upkeep", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Server) sweepTenantTickets(ctx context.Context, tenant string, now time.Time) error {
	ended, err := s.store.EndedITSMCases(ctx, tenant, ticketSweepBatch)
	if err != nil {
		return err
	}
	var failures store.RowFailures
	for _, t := range ended {
		if err := failures.Keep(ctx, "ended case of ticket "+t.ID, s.orch.EndTicketCase(ctx, tenant, t)); err != nil {
			return err
		}
	}
	stale, err := s.store.ITSMTicketsToRead(ctx, tenant, now.Add(-ticketReadInterval),
		orchestrator.TicketReadKeyPrefix, orchestrator.TicketReadKeySuffix(now), ticketSweepBatch)
	if err != nil {
		return err
	}
	for _, t := range stale {
		if err := failures.Keep(ctx, "read of ticket "+t.ID, s.orch.QueueTicketRead(ctx, tenant, t.ID, now)); err != nil {
			return err
		}
	}
	return failures.Err()
}
