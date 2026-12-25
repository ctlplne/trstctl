// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"strings"
	"testing"
)

// An earlier agent without an OpenSSL of its own refuses every attempt at a post-quantum
// certificate, so the job ends with the refusal, and the advice names both ways out.
func TestHostRefusalAdviceCoversThePostQuantumProbe(t *testing.T) {
	advice := HostRefusalAdvice("agent attempt 1: " + RenewRefusedNoPQCProbe)
	if !strings.Contains(advice, "present version of the agent") || !strings.Contains(advice, "tls_probe_openssl") || !strings.Contains(advice, "retry the renewal") {
		t.Fatalf("advice = %q", advice)
	}
	if HostRefusalAdvice("some other failure") != "" {
		t.Fatal("advice for a failure that a retry may repair")
	}
}
