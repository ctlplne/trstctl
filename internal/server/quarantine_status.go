// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"log/slog"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The /readyz members that count the stopped organizations. One stopped organization does
// not take the others off the load balancer, so readiness stays 200 and these say it.
const (
	ReadyStoppedOrganizations = "stopped_organizations"
	ReadyStoppedByNewer       = "stopped_by_newer_version"
	ReadyNoOrganizationServed = "no_organization_served"
)

// liftReadableQuarantines ends, before the catch-up, the quarantines for records that this
// version can read, and logs what it did for each organization.
func liftReadableQuarantines(ctx context.Context, proj *projections.Projector, log *events.Log, logger *slog.Logger) error {
	reviews, err := proj.LiftReadableQuarantines(ctx, log)
	if err != nil {
		return fmt.Errorf("server: review stopped organizations: %w", err)
	}
	for _, review := range reviews {
		if logger == nil {
			break
		}
		attrs := []any{slog.String("tenant_id", review.TenantID), slog.Uint64("record", review.FailedSequence)}
		if review.Lifted {
			logger.Info("an organization serves again: this version reads the record that stopped it", append(attrs, slog.Int("records_applied", review.Applied))...)
			continue
		}
		logger.Warn("an organization stays stopped: this version cannot apply its records; run trstctl --rebuild, or follow docs/runbooks/poisoned-event-quarantine.md",
			append(attrs, slog.String("error", review.Cause.Error()))...)
	}
	return nil
}

// logStoppedOrganizations writes the one line that a start has for organizations that are
// still stopped after the catch-up.
func logStoppedOrganizations(ctx context.Context, st *store.Store, logger *slog.Logger) error {
	stopped, err := st.ListProjectionTenantQuarantines(ctx)
	if err != nil || len(stopped) == 0 || logger == nil {
		return err
	}
	named := make([]string, 0, len(stopped))
	for _, s := range stopped {
		named = append(named, fmt.Sprintf("%s at record %d (%s)", s.TenantID, s.FailedSequence, s.ReasonCode))
	}
	logger.Error("organizations are stopped and refuse every request; see docs/runbooks/poisoned-event-quarantine.md",
		slog.Int("count", len(stopped)), slog.Any("organizations", named))
	return nil
}

// stoppedOrganizationsProbe reports the stopped organizations without failing readiness.
// It names no organization: the operator's status page is read by the people of one.
func stoppedOrganizationsProbe(st *store.Store, gauge *observ.Gauge) func(context.Context) error {
	return func(ctx context.Context) error {
		stopped, err := st.ListProjectionTenantQuarantines(ctx)
		if err != nil {
			return err
		}
		gauge.Set(float64(len(stopped)))
		if len(stopped) == 0 {
			return nil
		}
		served, newer := false, 0
		held := make(map[string]bool, len(stopped))
		for _, s := range stopped {
			held[s.TenantID] = true
			if s.ReasonCode == projections.QuarantineUnknownSchema {
				newer++
			}
		}
		tenants, err := st.ListTenants(ctx)
		if err != nil {
			return err
		}
		for _, tenant := range tenants {
			served = served || !held[tenant.TenantID]
		}
		public := map[string]any{ReadyStoppedOrganizations: len(stopped)}
		if newer > 0 {
			public[ReadyStoppedByNewer] = newer
		}
		if !served {
			public[ReadyNoOrganizationServed] = true
		}
		return observ.DegradedError{Public: public, Reason: fmt.Sprintf(
			"%d organization(s) stopped because records of their history cannot be applied, %d of them written by a newer version; the server log names them",
			len(stopped), newer)}
	}
}
