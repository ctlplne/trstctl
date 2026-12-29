// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// resolveInspectionRun makes the immutable command of one run of a firewall
// inspection source.
func (o *Orchestrator) resolveInspectionRun(ctx context.Context, tenantID string, source store.DiscoverySource, in store.DiscoveryRun, id, requestedBy string) (inspectiondiscovery.Command, error) {
	if in.DryRun {
		return inspectiondiscovery.Command{}, errors.New("orchestrator: firewall inspection discovery is already read-only and does not support dry-run")
	}
	cfg, err := inspectiondiscovery.DecodeConfig(source.Config)
	if err != nil {
		return inspectiondiscovery.Command{}, err
	}
	command := cfg.Resolve()
	if err := o.requireDiscoveryNetworkRelayForJob(ctx, tenantID, command.RequiredAgentID, inspectiondiscovery.Destination); err != nil {
		return inspectiondiscovery.Command{}, err
	}
	command.ID, command.SourceID, command.ScheduleID = id, in.SourceID, in.ScheduleID
	command.RetryOfRunID, command.RequestedBy = in.RetryOfRunID, requestedBy
	return command, command.Validate()
}

// BoundInspectionCommand returns the command of a job after checking it against
// the event that queued it.
func (o *Orchestrator) BoundInspectionCommand(ctx context.Context, tenantID, eventID string, payload []byte) (inspectiondiscovery.Command, error) {
	var empty inspectiondiscovery.Command
	if o.log == nil {
		return empty, errors.New("inspection discovery source log is unavailable")
	}
	event, found, err := o.log.EventByID(ctx, eventID)
	if err != nil {
		return empty, err
	}
	if !found || event.TenantID != tenantID || event.Type != projections.EventInspectionDiscoveryQueued {
		return empty, errors.New("inspection discovery job has no matching immutable source")
	}
	if err := projections.ValidateSchemaVersion(event); err != nil {
		return empty, err
	}
	source, err := inspectiondiscovery.DecodeCommand(event.Data)
	if err != nil {
		return empty, err
	}
	candidate, err := inspectiondiscovery.DecodeCommand(payload)
	if err != nil {
		return empty, err
	}
	want, _ := source.Digest()
	got, _ := candidate.Digest()
	if want != got {
		return empty, errors.New("inspection discovery job differs from its immutable source")
	}
	return source, nil
}

// reconcileInspectionRun restores the job of a queued run whose outbox row was
// lost.
func (o *Orchestrator) reconcileInspectionRun(ctx context.Context, ev events.Event) (bool, error) {
	if err := projections.ValidateSchemaVersion(ev); err != nil {
		return false, err
	}
	command, err := inspectiondiscovery.DecodeCommand(ev.Data)
	if err != nil {
		return false, err
	}
	finished, err := o.discoveryRunFinished(ctx, ev.TenantID, command.ID)
	if err != nil || finished {
		return false, err
	}
	inserted := false
	err = o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		var err error
		inserted, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: ev.TenantID, Destination: inspectiondiscovery.Destination,
			IdempotencyKey: ev.ID, Payload: ev.Data, RequiredAgentRole: command.RequiredAgentRole, RequiredAgentID: command.RequiredAgentID})
		return err
	})
	return inserted, err
}
