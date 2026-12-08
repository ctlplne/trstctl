// SPDX-License-Identifier: BUSL-1.1

package server

import (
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

func callBoundedOutboxDestinationNames() []string {
	names := make([]string, 0, len(callBoundedOutboxDestinations))
	for _, d := range callBoundedOutboxDestinations {
		names = append(names, d.Destination)
	}
	return names
}
