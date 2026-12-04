// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/breakglass/offline"
	"trstctl.com/trstctl/internal/crypto"
)

// N0118: the event carries the manifest fence digest and a UTC issued_at, and
// an event recorded under the legacy whole-JSON digest is still recognized.
func TestN0118ReconcileDataUsesFenceDigestAndUTC(t *testing.T) {
	zone := time.FixedZone("x", 5*3600+1800)
	b := breakglass.Bundle{RequestID: "r1", Subject: "s", Reason: "why", Approvals: []string{"a", "b"},
		IssuedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, zone)}
	fence, err := offline.FenceDigest(b)
	if err != nil {
		t.Fatal(err)
	}
	data, err := breakglassReconcileData(b, fence, b.IssuedAt.UTC())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		IssuedAt, BundleSHA256 string
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	got.IssuedAt, _ = raw["issued_at"].(string)
	got.BundleSHA256, _ = raw["bundle_sha256"].(string)
	if got.IssuedAt != "2026-01-01T21:34:05Z" || got.BundleSHA256 != fence {
		t.Fatalf("event data = %+v", got)
	}
	whole, _ := json.Marshal(b)
	if crypto.SHA256Hex(whole) == fence {
		t.Fatal("fence digest equals the whole-bundle digest")
	}
	legacy, err := breakglassReconcileData(b, crypto.SHA256Hex(whole), b.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if string(legacy) == string(data) {
		t.Fatal("legacy and current event data are identical; the replay fallback would be untested")
	}
}
