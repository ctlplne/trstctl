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
