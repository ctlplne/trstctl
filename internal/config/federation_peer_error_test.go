// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// A peer that is refused is named with keys that the peer has.
func TestFederationPeerErrorNamesKeysThatExist(t *testing.T) {
	c := &Config{Federation: Federation{Enabled: true, ClusterID: "west",
		Peers: []FederationPeer{{ID: "east", NATSURL: "nats://10.0.0.1:4222"}}}}
	errs := validateFederationConfig(c)
	if len(errs) != 1 {
		t.Fatalf("errors = %v", errs)
	}
	text := errs[0].Error()
	if !strings.Contains(text, "federation.peers[0].allow_plaintext_dev") || !strings.Contains(text, "federation.peers[0].nats_url") ||
		strings.Contains(text, "nats.url") {
		t.Fatalf("error = %q", text)
	}
}
