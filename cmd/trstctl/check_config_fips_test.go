// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// Blind trial 7: --check-config passed a FIPS requirement the start refused.
// Without an active module it refuses the same way; with one it passes.
func TestCheckConfigEnforcesARequiredFIPSModule(t *testing.T) {
	cfg := config.Default()
	var out bytes.Buffer
	_, err := runOneShotCommand(t.Context(), cfg, rootFlags{checkConfig: true, fipsRequired: true}, &out)
	if crypto.FIPSEnabled() {
		if err != nil {
			t.Fatalf("check-config with an active FIPS module = %v", err)
		}
		return
	}
	if !errors.Is(err, crypto.ErrFIPSRequiredButInactive) {
		t.Fatalf("check-config with --fips and no module = %v, want ErrFIPSRequiredButInactive", err)
	}
	if _, err := runOneShotCommand(t.Context(), cfg, rootFlags{checkConfig: true}, &out); errors.Is(err, crypto.ErrFIPSRequiredButInactive) {
		t.Fatal("check-config without a FIPS requirement refused for FIPS")
	}
}
