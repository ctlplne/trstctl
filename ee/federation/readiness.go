// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/server"
)

// federationLagTolerance is how long a backlog may last before readiness says so.
const federationLagTolerance = 30 * time.Second

// ImportReadiness reports, in /readyz, a federation import that is not keeping
// this cluster current (C0428): a peer that cannot move past an event, or a
// source tenant being passed over because its events cannot be read here. It is
// degraded, never failed. The cluster importing from a peer is the one traffic
// moves to when that peer is lost, so a peer problem must not take this cluster
// out of rotation; it must be visible to whoever decides to fail over, because
// the read state here is behind for the named scope.
func (w *Worker) ImportReadiness(context.Context) error { return importReadiness(w) }

func importReadiness(worker any) error {
	var parts []string
	if reporter, ok := worker.(server.FederationStallReporter); ok {
		if stalled, late := reporter.StallCounts(); stalled > 0 {
			parts = append(parts, fmt.Sprintf("%d peer(s) stalled, %d past the recovery point objective", stalled, late))
		}
	}
	if reporter, ok := worker.(server.FederationLagReporter); ok {
		// A passing backlog is how import works; a lasting one is not.
		if events, lasting := reporter.Behind(); events > 0 && lasting > federationLagTolerance {
			parts = append(parts, fmt.Sprintf("%d peer event(s) not imported for %s", events, lasting.Round(time.Second)))
		}
	}
	if reporter, ok := worker.(server.FederationHoldReporter); ok {
		if held := reporter.HeldTenantCount(); held > 0 {
			parts = append(parts, fmt.Sprintf("%d source tenant(s) held: their events are not imported", held))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return observ.Degraded("federation import is behind: " + strings.Join(parts, "; "))
}
