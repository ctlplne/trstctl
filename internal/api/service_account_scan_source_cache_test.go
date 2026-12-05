// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A kept proof is reused only for the same tenant, scan and row digest, and
// only for a short time; the cache stays small.
func TestVerifiedScanSourcesReuseOnlyAnUnchangedRecentProof(t *testing.T) {
	var cache verifiedScanSources
	now := time.Now()
	entry := verifiedScanSource{fingerprint: "digest-1", scan: store.ServiceDependentScan{ID: "scan-1"}, verifiedAt: now}
	cache.put("tenant-a", entry)
	if _, ok := cache.get("tenant-a", "scan-1", "digest-1", now.Add(time.Second)); !ok {
		t.Fatal("an unchanged recent proof was not reused")
	}
	for name, probe := range map[string]struct {
		tenant, scan, fingerprint string
		at                        time.Time
	}{
		"a changed row":         {"tenant-a", "scan-1", "digest-2", now.Add(time.Second)},
		"another tenant":        {"tenant-b", "scan-1", "digest-1", now.Add(time.Second)},
		"another scan":          {"tenant-a", "scan-2", "digest-1", now.Add(time.Second)},
		"an expired proof":      {"tenant-a", "scan-1", "digest-1", now.Add(verifiedScanSourceTTL)},
		"a clock that ran back": {"tenant-a", "scan-1", "digest-1", now.Add(-time.Second)},
		"an empty digest":       {"tenant-a", "scan-1", "", now.Add(time.Second)},
	} {
		if _, ok := cache.get(probe.tenant, probe.scan, probe.fingerprint, probe.at); ok {
			t.Errorf("%s reused the proof", name)
		}
	}
	cache.put("tenant-a", verifiedScanSource{scan: store.ServiceDependentScan{ID: "no-digest"}, verifiedAt: now})
	if _, ok := cache.get("tenant-a", "no-digest", "", now); ok {
		t.Error("a proof with no digest was kept")
	}
	for i := 0; i < 3*verifiedScanSourceMax; i++ {
		cache.put("tenant-a", verifiedScanSource{fingerprint: "d", scan: store.ServiceDependentScan{ID: fmt.Sprintf("scan-%03d", i+10)}, verifiedAt: now.Add(time.Duration(i) * time.Millisecond)})
	}
	if len(cache.entries) > verifiedScanSourceMax {
		t.Fatalf("cache holds %d proofs, want at most %d", len(cache.entries), verifiedScanSourceMax)
	}
	last := fmt.Sprintf("scan-%03d", 3*verifiedScanSourceMax+9)
	if _, ok := cache.get("tenant-a", last, "d", now.Add(time.Second)); !ok {
		t.Error("the newest proof was evicted")
	}
}
