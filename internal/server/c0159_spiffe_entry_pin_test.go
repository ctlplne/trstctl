// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// C0159: a name a registration entry references needs a pinned enrollment token.
func TestC0159SPIFFEEntryNamesRequirePinnedEnrollment(t *testing.T) {
	cfg := config.SPIFFEProtocol{Enabled: true, TenantID: "t1", Entries: []config.SPIFFEEntry{{Agent: "host-b"}}}
	check := spiffeEntryPinRequired(cfg)
	for _, tc := range []struct {
		tenant, name string
		want         bool
	}{{"t1", "host-b", true}, {"t1", "host-a", false}, {"t2", "host-b", false}} {
		if got, err := check(t.Context(), tc.tenant, tc.name); err != nil || got != tc.want {
			t.Errorf("%s/%s = %v %v, want %v", tc.tenant, tc.name, got, err, tc.want)
		}
	}
	cfg.Enabled = false
	if got, _ := spiffeEntryPinRequired(cfg)(t.Context(), "t1", "host-b"); got {
		t.Error("a disabled SPIFFE protocol pinned a name")
	}
}
