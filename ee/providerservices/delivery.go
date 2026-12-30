// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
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
	// RMMActionAllowed checks the operator who requested this event in this tenant.
	// A missing check refuses the action.
	RMMActionAllowed func(ctx context.Context, request events.Event) (bool, error)
}

// Delivery carries out the Provider's queued work against its outside systems.
type Delivery struct {
	billingSync config.ProviderBillingSync
	store       *store.Store
	log         *events.Log
	orch        Commands
	outbound    func(endpoint string, allowPrivate, allowInsecureLoopback bool, privateCIDRs []string) (*http.Client, error)
	// agentEnroll mints the one-time token an agent installed through an RMM
	// enrolls with; agentServer and agentServerName are where it enrolls.
	agentEnroll      editionseam.AgentEnrollment
	agentServer      string
	agentServerName  string
	billingWritable  func() bool
	servicesWritable func() bool
	rmmActionAllowed func(context.Context, events.Event) (bool, error)
}

// OutboxFactory attaches the deliveries to the served outbox.
func OutboxFactory(o Options) editionseam.LicensedOutboxFactory {
	return func(d editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		if d.Store == nil || d.Orchestrator == nil || d.OutboundHTTPClient == nil {
			return nil, errors.New("providerservices: the deliveries need the store, the orchestrator and the outbound client")
		}
		return &Delivery{billingSync: o.Sync, store: d.Store, log: d.Log, orch: Commands{Orchestrator: d.Orchestrator},
			outbound: d.OutboundHTTPClient, agentEnroll: d.AgentEnrollment, agentServer: d.AgentServer,
			agentServerName: d.AgentServerName, billingWritable: o.BillingWritable, servicesWritable: o.ServicesWritable,
			rmmActionAllowed: o.RMMActionAllowed}, nil
	}
}

var errProviderAuthority = errors.New("server: cannot verify current Provider permissions")

// Check the current defaults, then read only this tenant's permission
// changes. Claimed customers must have allowed the class before the request.
// Claiming a workspace ends authority based on setup defaults. Opting in
// later starts a new period, as does a refusal followed by a new grant.
// A legacy documentation sync has no position and cannot prove prior
// opt-in. The next scheduled sync carries its own position.
func (d *Delivery) customerAllows(ctx context.Context, m orchestrator.Message, class string, requestSequence uint64) (bool, error) {
	modes, claimed, err := d.store.EffectiveProviderPermissions(ctx, m.TenantID)
	if err != nil || d.log == nil {
		return false, errProviderAuthority
	}
	if modes[class] != store.ProviderModeAllow {
		return false, nil
	}
	head, err := d.log.LastSequence(ctx)
	if err != nil || head < requestSequence {
		return false, errProviderAuthority
	}
	prior := ""
	withdrawn := false
	err = d.log.ReplayTenantIndexedTypesThrough(ctx, m.TenantID, 1, head, []string{projections.EventProviderPermissionsSet}, func(e events.Event) error {
		var change projections.ProviderPermissionsSet
		if json.Unmarshal(e.Data, &change) != nil {
			return errProviderAuthority
		}
		if mode, changed := change.Operations[class]; changed {
			if e.Sequence <= requestSequence {
				prior = mode
			} else if mode == store.ProviderModeRefuse {
				withdrawn = true
			}
		}
		return nil
	})
	if err != nil {
		return false, errProviderAuthority
	}
	return !withdrawn && prior != store.ProviderModeRefuse && (!claimed || prior == store.ProviderModeAllow), nil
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
