// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package providerservices is the Provider's automation in managed customers'
// outside systems, and the provisioning of a managed customer: the commands that
// record and queue the work, and the deliveries that carry it out. Core keeps the
// events, the read model, the outbox destinations and the repair of accepted work.
package providerservices

import (
	"context"

	"trstctl.com/trstctl/internal/orchestrator"
)

// Commands are the Provider's commands over the served orchestrator.
type Commands struct {
	*orchestrator.Orchestrator
	// LastSequence anchors periodic documentation syncs to the retained
	// event history even though the sweep itself has no request event.
	LastSequence func(context.Context) (uint64, error)
}

// truncateBytes bounds s to max bytes on a rune boundary.
func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
