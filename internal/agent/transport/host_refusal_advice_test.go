// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"strings"
	"testing"
)

// A host that has no OpenSSL pinned for a post-quantum certificate refuses every attempt, so the
// job ends with the refusal and the advice names the setting.
func TestHostRefusalAdviceCoversThePostQuantumProbe(t *testing.T) {
	advice := HostRefusalAdvice("agent attempt 1: " + RenewRefusedNoPQCProbe)
	if !strings.Contains(advice, "tls_probe_openssl") || !strings.Contains(advice, "retry the renewal") {
		t.Fatalf("advice = %q", advice)
	}
	if HostRefusalAdvice("some other failure") != "" {
		t.Fatal("advice for a failure that a retry may repair")
	}
}
