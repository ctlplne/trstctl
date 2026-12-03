// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"testing"

	"trstctl.com/trstctl/internal/pluginhost"
)

// TestC0444ADifferentModuleAtTheApprovedVersionIsNotApproved pins that an
// approval names one build: another module carrying the same version number
// waits for approval instead of running.
func TestC0444ADifferentModuleAtTheApprovedVersionIsNotApproved(t *testing.T) {
	manifest := pluginhost.Manifest{Name: "partner-lb", Version: "1.2.0", ModuleSHA256: "bb"}
	manifest.HostAPI.Min, manifest.HostAPI.Max = pluginhost.HostAPIVersion, pluginhost.HostAPIVersion
	v := verifiedModule{name: "partner-lb", manifest: manifest, provenance: pluginhost.Provenance{Publisher: "pub", Digest: "sha256:bb"}}
	approved := ModuleApproval{Version: "1.2.0", ModuleSHA256: "aa", Publisher: "pub"}
	if st := v.status(pluginhost.NewGrant(), approved); st.State != ModuleAwaitingApproval {
		t.Fatalf("a different build at the approved version = %s (%s); want awaiting approval", st.State, st.Reason)
	}
	approved.ModuleSHA256 = "bb"
	if st := v.status(pluginhost.NewGrant(), approved); st.State != ModuleLoaded {
		t.Fatalf("the approved build = %s (%s); want loaded", st.State, st.Reason)
	}
}
