// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// C0492: the agent-chosen distrust entry never reaches the control plane's reason.
func TestC0492DistrustReasonIgnoresAgentText(t *testing.T) {
	const marker = "INJECTED<script>marker"
	_, reason := distrustRemovalStatus(relay.DistrustRemovalReport{State: relay.DistrustRemovalRemoved, DistrustEntry: marker})
	if strings.Contains(reason, marker) || reason == "" {
		t.Fatalf("reason %q carries agent text", reason)
	}
}
