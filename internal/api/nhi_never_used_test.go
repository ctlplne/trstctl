// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// A key that the provider says was never used is the most unused one there is.
func TestNeverUsedCloudKeyReadsNever(t *testing.T) {
	for name, tc := range map[string]struct {
		meta map[string]any
		want string
	}{
		"never used":       {map[string]any{"never_used": true}, nhiLastUsedNever},
		"used":             {map[string]any{"last_used_at": "2026-01-02T03:04:05Z"}, nhiLastUsedRecorded},
		"use not readable": {map[string]any{"last_use_unknown": true}, nhiLastUsedNotRecorded},
	} {
		item := nhiInventoryItem{Source: "discovery_finding", Metadata: marshalNHIInventoryMetadata(tc.meta)}
		describeNHIRecord(&item)
		if item.LastUsed != tc.want {
			t.Errorf("%s: last_used = %q, want %q", name, item.LastUsed, tc.want)
		}
	}
}
