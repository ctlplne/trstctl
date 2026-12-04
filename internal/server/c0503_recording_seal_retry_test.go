// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
	"time"
)

// C0503: a manifest left by an unfinished seal is adopted when it matches.
func TestC0503AdoptsMatchingStoredManifestOnly(t *testing.T) {
	first := recordingManifest{TenantID: "t", SessionID: "s", ChainHead: "abc", Bytes: 9, SealedAt: time.Unix(1000, 0).UTC()}
	stored, _ := json.Marshal(first)
	retry := first
	retry.SealedAt = time.Unix(2000, 0).UTC()
	body, got, err := adoptStoredRecordingManifest(stored, retry)
	if err != nil || string(body) != string(stored) || !got.SealedAt.Equal(first.SealedAt) {
		t.Fatalf("matching manifest not adopted: %v", err)
	}
	other := retry
	other.ChainHead = "different"
	if _, _, err := adoptStoredRecordingManifest(stored, other); err == nil {
		t.Fatal("a manifest for a different chain head was adopted")
	}
	if _, _, err := adoptStoredRecordingManifest([]byte("{"), retry); err == nil {
		t.Fatal("garbage was adopted")
	}
}

// C0503: a recording whose seal failed is skipped for a while, so rows that
// keep failing do not hold the idle worker's window.
func TestC0503FailedSealBacksOffThenRetries(t *testing.T) {
	b := new(sealBackoff)
	now := time.Unix(5000, 0).UTC()
	b.fail("s1", now)
	if got := b.skipping(now.Add(time.Minute)); len(got) != 1 || got[0] != "s1" {
		t.Fatalf("a failed seal is not skipped: %v", got)
	}
	b.ok("s1")
	if got := b.skipping(now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("a sealed recording is still skipped: %v", got)
	}
	b.fail("s2", now)
	if got := b.skipping(now.Add(sealBackoffFor + time.Second)); len(got) != 0 {
		t.Fatalf("the backoff never ends: %v", got)
	}
	for i := 0; i < sealBackoffMax+50; i++ {
		b.fail(string(rune('a'+i%26))+time.Duration(i).String(), now)
	}
	if got := b.skipping(now); len(got) > sealBackoffMax {
		t.Fatalf("the backoff is unbounded: %d", len(got))
	}
}
