// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Options are what the deliveries need besides what Core gives every attached
// outbox handler.
type Options struct {
	// Sync names the Provider's outside systems.
	Sync config.ProviderBillingSync
	// BillingWritable and ServicesWritable report whether the license lets usage
	// be pushed, and tickets, devices and documentation records be written. While
	// one says no, its accepted deliveries wait in the queue. Nil means yes.
	BillingWritable  func() bool
	ServicesWritable func() bool
}

// Delivery carries out the Provider's queued work against its outside systems.
type Delivery struct {
	billingSync config.ProviderBillingSync
	store       *store.Store
	orch        Commands
	outbound    func(endpoint string, allowPrivate, allowInsecureLoopback bool, privateCIDRs []string) (*http.Client, error)
	// agentEnroll mints the one-time token an agent installed through an RMM
	// enrolls with; agentServer and agentServerName are where it enrolls.
	agentEnroll      editionseam.AgentEnrollment
	agentServer      string
	agentServerName  string
	billingWritable  func() bool
	servicesWritable func() bool
}

// OutboxFactory attaches the deliveries to the served outbox.
func OutboxFactory(o Options) editionseam.LicensedOutboxFactory {
	return func(d editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		if d.Store == nil || d.Orchestrator == nil || d.OutboundHTTPClient == nil {
			return nil, errors.New("providerservices: the deliveries need the store, the orchestrator and the outbound client")
		}
		return &Delivery{billingSync: o.Sync, store: d.Store, orch: Commands{Orchestrator: d.Orchestrator},
			outbound: d.OutboundHTTPClient, agentEnroll: d.AgentEnrollment, agentServer: d.AgentServer,
			agentServerName: d.AgentServerName, billingWritable: o.BillingWritable, servicesWritable: o.ServicesWritable}, nil
	}
}

// DeliverLicensed sends one queued Provider delivery. Without a current license
// nothing is sent and the row waits.
func (d *Delivery) DeliverLicensed(ctx context.Context, m orchestrator.Message) (bool, error) {
	if !orchestrator.IsProviderDelivery(m.Destination) {
		return false, nil
	}
	writable := d.servicesWritable
	if m.Destination == orchestrator.DestinationBillingSync {
		writable = d.billingWritable
	}
	if writable != nil && !writable() {
		return true, orchestrator.WaitForProviderLicense()
	}
	switch m.Destination {
	case orchestrator.DestinationBillingSync:
		return true, d.handleBillingSync(ctx, m)
	case orchestrator.DestinationPSATicket:
		return true, d.handlePSATicket(ctx, m)
	case orchestrator.DestinationRMMInventory:
		return true, d.handleRMMInventory(ctx, m)
	case orchestrator.DestinationRMMAction:
		return true, d.handleRMMAction(ctx, m)
	default:
		return true, d.handleDocRecord(ctx, m)
	}
}

// DeliverLicensedTerminalFailure records a period or a ticket operation that
// failed for good.
func (d *Delivery) DeliverLicensedTerminalFailure(ctx context.Context, m orchestrator.Message, cause error) (bool, error) {
	switch m.Destination {
	case orchestrator.DestinationBillingSync:
		return true, d.failBillingSyncTerminal(ctx, m, cause)
	case orchestrator.DestinationPSATicket:
		return true, d.failPSATicketTerminal(ctx, m, cause)
	}
	return false, nil
}
