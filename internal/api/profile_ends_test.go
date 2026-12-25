// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// The list of certificate rules says when a rule ends and whether it already has, from the spec
// of its active version.
func TestProfileResponseShowsTheEndOfARule(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	future := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	spec := func(end time.Time) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"name": "legacy-2048", "ends_at": end})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	ended := toProfileResponse(store.ProfileRecord{Name: "legacy-2048", Active: true, Spec: spec(past)})
	if ended.EndsAt == nil || !ended.EndsAt.Equal(past) || !ended.Ended {
		t.Fatalf("a rule past its end: %+v", ended)
	}
	running := toProfileResponse(store.ProfileRecord{Name: "legacy-2048", Active: true, Spec: spec(future)})
	if running.EndsAt == nil || !running.EndsAt.Equal(future) || running.Ended {
		t.Fatalf("a rule before its end: %+v", running)
	}
	if standing := toProfileResponse(store.ProfileRecord{Name: "standing", Active: true, Spec: json.RawMessage(`{"name":"standing"}`)}); standing.EndsAt != nil || standing.Ended {
		t.Fatalf("a rule with no end: %+v", standing)
	}
	if old := toProfileResponse(store.ProfileRecord{Name: "legacy-2048", Active: false, Spec: spec(past)}); old.Ended {
		t.Fatal("an older version of a rule cannot be the one that has ended")
	}
}
