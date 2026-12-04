// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/store"
)

// TestC0416AgentCBOMLocationsDoNotCollide proves an agent named "web" has no
// reconciliation prefix that matches the assets of an agent named "web:01".
func TestC0416AgentCBOMLocationsDoNotCollide(t *testing.T) {
	findings := []store.DiscoveryFinding{{
		Kind: "crypto_library", Ref: "/usr/lib/libssl.so",
		Metadata: []byte(`{"library":"openssl","library_version":"3.0"}`),
	}}
	victim, _, ok := agentCBOMFindings("web:01", agentdiscovery.SourceCryptoLibrary, findings)
	if !ok || len(victim) != 1 {
		t.Fatalf("victim findings = %d ok=%t", len(victim), ok)
	}
	plain, _, _ := agentCBOMFindings("web", agentdiscovery.SourceCryptoLibrary, findings)
	if strings.HasPrefix(victim[0].Location, agentCBOMOwner("web")+":") {
		t.Fatalf("location %q is inside agent web's prefix", victim[0].Location)
	}
	if !strings.HasPrefix(plain[0].Location, "web:") || !strings.HasPrefix(victim[0].Location, agentCBOMOwner("web:01")+":") {
		t.Fatalf("locations %q, %q", plain[0].Location, victim[0].Location)
	}
}
