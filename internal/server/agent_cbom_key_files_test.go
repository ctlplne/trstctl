// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/store"
)

// Every key file that has a finding is a CBOM asset: an Ed25519 host key by its type and
// size, and an encrypted key by the fact that its type is hidden.
func TestKeyFilesWithAFindingAreCBOMAssets(t *testing.T) {
	findings := []store.DiscoveryFinding{
		{Kind: "private_key", Ref: "/etc/ssh/ssh_host_ed25519_key", Metadata: []byte(`{"key_algorithm":"Ed25519"}`)},
		{Kind: "private_key", Ref: "/keys/encrypted-rsa3072.key", Metadata: []byte(`{"key_algorithm":"","encrypted":"true"}`)},
		{Kind: "private_key", Ref: "/keys/other.key", Metadata: []byte(`{"key_algorithm":""}`)},
	}
	got, _, ok := agentCBOMFindings("web", agentdiscovery.SourcePrivateKey, findings)
	if !ok || len(got) != 2 {
		t.Fatalf("key assets = %d, want the Ed25519 key and the encrypted key", len(got))
	}
	if got[0].Algorithm != "Ed25519" || got[0].KeyBits != 256 {
		t.Fatalf("host key = %s/%d", got[0].Algorithm, got[0].KeyBits)
	}
	if got[1].Algorithm != "unknown" || len(got[1].Class.Reasons) != 1 {
		t.Fatalf("encrypted key = %+v", got[1])
	}
}
