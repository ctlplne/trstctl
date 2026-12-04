// SPDX-License-Identifier: BUSL-1.1
package offline

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// TestC0202OneKeyUnderTwoCustodianNamesIsRefused: a two-of-three roster in
// which two names hold the same key is not a quorum of distinct holders.
func TestC0202OneKeyUnderTwoCustodianNamesIsRefused(t *testing.T) {
	key := func() []byte {
		t.Helper()
		der, _, err := crypto.GenerateEd25519KeyPair()
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	first, second, third := key(), key(), key()
	policy := OfflinePolicy{
		TenantID: "11111111-1111-1111-1111-111111111111", DeploymentID: "deployment", Epoch: 1, Threshold: 2,
		MaxTTLSeconds: 3600, PermittedDNSSuffixes: []string{".example.test"},
		Custodians: []OfflineCustodian{{ID: "alice", PublicKeyDER: first}, {ID: "bob", PublicKeyDER: second}, {ID: "carol", PublicKeyDER: third}},
	}
	if err := ValidateOfflinePolicy(policy); err != nil {
		t.Fatalf("a roster of distinct keys was refused: %v", err)
	}
	policy.Custodians[2].PublicKeyDER = append([]byte(nil), first...)
	if err := ValidateOfflinePolicy(policy); err == nil || !strings.Contains(err.Error(), "share one public key") {
		t.Fatalf("a roster with one key under two names = %v; want refused", err)
	}
}
