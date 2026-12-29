// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"log/slog"
	"sync"

	"trstctl.com/trstctl/internal/orchestrator"
)

// providerWaitNoted holds the destinations this process already reported as waiting.
var providerWaitNoted sync.Map

// noteProviderWait says once for each destination, while this process runs, that
// accepted Provider work is waiting. The provider's status page counts it.
func noteProviderWait(m orchestrator.Message) {
	if _, said := providerWaitNoted.LoadOrStore(m.Destination, true); said {
		return
	}
	slog.Default().Warn("Provider work waits: this program has no Provider license for it, so nothing is sent. It goes on when a Provider license is in place.",
		"destination", m.Destination)
}
