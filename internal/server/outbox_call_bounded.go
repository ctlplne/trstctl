// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// callBoundedOutboxDestinations lists the outbox destinations whose handler does
// all of its work inside the Deliver call: no goroutine outlives it, no remote
// request keeps executing after it returns, and the only hand-off is a durable
// enqueue of another row. A returned error therefore proves the invocation
// stopped and its receiver-pending marker is released at return (see
// orchestrator.WithCallBoundedDestinations). A destination that calls a remote
// receiver or an agent directly must not be listed: a timed-out remote call may
// still be executing.
//
// Not listed on purpose (each reaches a receiver outside this process): every
// external-CA, secret-sync, cloud, OAuth-provider, ITSM/PSA/RMM/billing,
// connector.deploy, notification and CT-log destination.
var callBoundedOutboxDestinations = []struct{ Destination, Reason string }{
	{"ca.issue", "local store, isolated-signer call and durable enqueue of any connector.deploy or external-ca.issue row"},
	{"ca.renew", "same local store, signer and durable-enqueue path as ca.issue; a host renewal is handed off only by durably enqueuing an agent command"},
	{orchestrator.DestinationFleetReissuanceBatch, "reads and event-sourced transitions only; each reissuance is a durable enqueue handled by its own row"},
	{orchestrator.DestinationMigrationApplianceIssue, "signer mint, event-sourced record and durable enqueue of connector.deploy"},
	{store.CertificateCRLPublicationDestination, "signs the CRL through the signer and appends it to the event log; it pushes nothing to remote storage"},
	{orchestrator.DestinationRotateVerification, "reads signed verification receipts and records event-sourced transitions; it contacts no receiver"},
}

// callBoundedDeliveryTimeout is how long work that ends inside this installation may take.
// The general deadline is there to stop waiting for a receiver that does not answer. Here
// nothing else is waited for: the time goes to the signer, the event log and the read model,
// which take turns, so on a busy host a command needs longer and is not stuck. Giving up on
// it only repeats what it had already done. Its lease follows it, so another replica still
// takes over within one lease from a worker that died. It stays below the two minutes after
// which an idempotency claim counts as abandoned, with room to record the result.
const callBoundedDeliveryTimeout = 75 * time.Second

// takeOverInterruptedWork starts what a stopped leader had in hand again at once. If that
// fails, each piece of it starts when its lease runs out.
func (s *Server) takeOverInterruptedWork(ctx context.Context) {
	if s.outbox == nil {
		return
	}
	n, err := s.outbox.TakeOverLocalWork(ctx)
	switch {
	case s.logger == nil:
	case err != nil && ctx.Err() == nil:
		s.logger.Warn("work that a stopped control plane had in hand waits for its lease to end", slog.String("error", err.Error()))
	case n > 0:
		s.logger.Info("took over work that a stopped control plane had in hand", slog.Int64("deliveries", n))
	}
}

func callBoundedOutboxDestinationNames() []string {
	names := make([]string, 0, len(callBoundedOutboxDestinations))
	for _, d := range callBoundedOutboxDestinations {
		names = append(names, d.Destination)
	}
	return names
}
