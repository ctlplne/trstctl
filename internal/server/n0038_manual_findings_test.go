// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestN0038RecorderSkipsReservedKindsInStoredSources proves a source row saved
// before the API refused collector-owned kinds still cannot record them. The
// dispatcher has no orchestrator, so recording one would panic.
func TestN0038RecorderSkipsReservedKindsInStoredSources(t *testing.T) {
	d := &issuanceDispatcher{}
	src := store.DiscoverySource{ID: "s", Kind: "network",
		Config: []byte(`{"findings":[{"kind":"cloud_access_key","ref":"AKIAEXAMPLE"},{"kind":" Secret_Store_API_Key ","ref":"k"}]}`)}
	rep, err := d.recordManualDiscoveryFindings(t.Context(), "11111111-1111-4111-8111-111111111111", src, "run")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 2 || rep.Discovered != 0 {
		t.Fatalf("report = %+v, want both reserved findings failed", rep)
	}
}
