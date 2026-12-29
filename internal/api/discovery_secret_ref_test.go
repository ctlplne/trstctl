// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// A reference that every run would refuse is refused when it is entered.
func TestCloudDiscoveryRefusesASecretStoreReference(t *testing.T) {
	cfg := json.RawMessage(`{"providers":[{"provider":"aws-acm","region":"us-east-1","access_key_id_ref":"secret://aws/key"}]}`)
	err := (&API{}).requireDiscoveryCredentialRefsBound("tenant", "cloud_certificate", cfg)
	if err == nil || !strings.Contains(err.Error(), "env:NAME") {
		t.Fatalf("err = %v", err)
	}
}
