// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"testing"
	"trstctl.com/trstctl/internal/events"
)

// Historical protected payloads are bound to these digests. A field, shape
// or rule change needs a new event, even if an ordinary JSON read succeeds.
func TestExistingPrivacyDigests(t *testing.T) {
	for name, want := range map[string]string{
		"cmdb_sync.instance.disabled":  "70b4830be21a12473f74116d6924fd863b90f6cab85ebcc9a2af8a0d5cf42985",
		"cmdb_sync.instance.enabled":   "de1f39d6362783389e82d8804ec6021aac7f1e895d56d20e3e5c5c1c1b4cb030",
		"cmdb_sync.instance.previewed": "c74e6df592b13e28b3d4d4d7c282ac0243095dfcf4f60f98fd7bd168a7566718",
		"cmdb_sync.instance.removed":   "222e011d6677d73ae4f4d01343334c8db8ec932a2d60c591bb278cbede15f2b2",
		"cmdb_sync.instance.saved":     "306863f753d257917a7d0839cb7db4034311b56e2f98066a9973f79eec8f817a",
		"cmdb_sync.instance.state":     "ecfe353b285e3c2f73271a23e2e52325029a4461eb9a426bc3bfbecd71afbb21",
		"cmdb_sync.item.recorded":      "572a9a0fbc1e52a19e4b6e9ac0fc3f2452406e1d3b67b9cab23ba6046cef7997",
	} {
		if got, err := events.PrivacyEventPolicyDigest(name, 1); err != nil || got != want {
			t.Errorf("%s v1 policy digest %q, want %q: %v", name, got, want, err)
		}
	}
}
