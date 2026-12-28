// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
)

func rolloutRenewScope() orchestrator.DestinationScope {
	return orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}}
}

func pauseBriefly() { time.Sleep(20 * time.Millisecond) }
