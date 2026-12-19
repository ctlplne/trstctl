// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"
	"time"
)

func TestVaultRoleBackdate(t *testing.T) {
	for value, seconds := range map[string]int{"": 30, "0s": 0, "90s": 90, "2m": 120, "250ms": -1, "-1s": -1, "invalid": -1} {
		c := ExternalCAConfig{Type: "vaultpki", NotBeforeDuration: value}
		d, err := c.VaultBackdate()
		if (err != nil) != (seconds < 0) || err == nil && d != time.Duration(seconds)*time.Second {
			t.Fatalf("value %q: %s, %v", value, d, err)
		}
	}
	if len(validateExternalCAFieldScope("issuer", ExternalCAConfig{Type: "adcs", NotBeforeDuration: "10s"})) == 0 {
		t.Fatal("accepted Vault backdate on an unrelated issuer")
	}
}
