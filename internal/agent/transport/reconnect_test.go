// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"testing"
	"time"
)

// An agent must be back within a minute of the control plane. gRPC's default
// schedule waits up to two minutes between tries and fails every call until the
// next one, and without jitter a fleet comes back in the same second.
func TestReconnectBackoffIsCappedAndJittered(t *testing.T) {
	if ReconnectBackoff.MaxDelay <= 0 || ReconnectBackoff.MaxDelay > 30*time.Second {
		t.Fatalf("reconnect wait is capped at %s, want at most 30s", ReconnectBackoff.MaxDelay)
	}
	if ReconnectBackoff.Jitter < 0.2 {
		t.Fatalf("reconnect jitter is %v, want at least 0.2 so that a fleet does not return in the same second", ReconnectBackoff.Jitter)
	}
}
