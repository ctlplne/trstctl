// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestC0348DueRunResponseHidesUnreadableSecrets proves run-due output blanks the
// key and references of a run whose secret the caller may not read.
func TestC0348DueRunResponseHidesUnreadableSecrets(t *testing.T) {
	body, _ := json.Marshal(secretRotationDueRunResponse{Ran: 2, Runs: []secretRotationScheduleRunResponse{
		{ScheduleID: "s1", Status: "ok", Rotation: secretRotationResponse{Key: "app/dev/DB", OldRef: "ref-dev", NewRef: "ref-dev2"}},
		{ScheduleID: "s2", Status: "ok", Rotation: secretRotationResponse{Key: "app/prod/DB", OldRef: "ref-prod", NewRef: "ref-prod2"}},
	}})
	out := redactDueRuns(body, func(key string) bool { return !strings.HasPrefix(key, "app/prod/") })
	if strings.Contains(string(out), "prod") {
		t.Fatalf("restricted name or reference leaked: %s", out)
	}
	var got secretRotationDueRunResponse
	if err := json.Unmarshal(out, &got); err != nil || got.Runs[0].Rotation.Key != "app/dev/DB" || got.Runs[1].ScheduleID != "s2" || got.Runs[1].Status != "ok" {
		t.Fatalf("readable run changed or schedule identity lost: %s (%v)", out, err)
	}
}
