// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestMCPInterimExpiryResult(t *testing.T) {
	const owner = "a641859b-1db0-4283-9376-078dfbd52220"
	const revision = "5fd6de91-924b-4213-8d28-0b6fe2e3d133"
	for _, body := range []string{`{}`, `{"responder_id":"other@example.test","revision":""}`, `{"responder_id":"` + owner + `","revision":""}`} {
		if _, err := mcpExpiryCoverage([]byte(body)); err == nil {
			t.Fatal("accepted incomplete or unsafe coverage result")
		}
	}
	for _, id := range []string{"", owner} {
		row, err := mcpExpiryCoverage([]byte(`{"responder_id":"` + id + `","revision":"` + revision + `","email":"hidden@example.test"}`))
		b, _ := json.Marshal(row)
		if err != nil || row.Attributes["responder_id"] != id || row.Attributes["revision"] != revision || (row.Attributes["configured"] == "true") != (id != "") || strings.Contains(string(b), "@") {
			t.Fatal("wrong or unsafe coverage result")
		}
	}
}

func TestOwnershipGapGuidanceNamesTheOperatorAction(t *testing.T) {
	for _, term := range []string{"next_cursor", store.UnownedNoOwner, store.UnownedIncompleteOwner, store.UnownedUnattested, store.UnownedStale} {
		if strings.Contains(unownedGuidance, term) {
			t.Errorf("operator guidance contains API field %q", term)
		}
	}
	if !strings.Contains(unownedGuidance, "this page") {
		t.Error("guidance lost the scope of the counts")
	}
	for reason, action := range map[string]string{
		store.UnownedNoOwner:         "Assign",
		store.UnownedIncompleteOwner: "application and environment",
		store.UnownedUnattested:      "confirm",
		store.UnownedStale:           "expired",
	} {
		if detail := unownedReasonDetail(reason); !strings.Contains(detail, action) {
			t.Errorf("missing action for %s: %q", reason, detail)
		}
	}
}

func TestMCPOwnershipQueueFields(t *testing.T) {
	for _, reason := range []string{store.UnownedNoOwner, store.UnownedIncompleteOwner, store.UnownedUnattested, store.UnownedStale} {
		row, _ := json.Marshal(UnownedIdentity{IdentityID: "alpha", Status: "issued", Name: "private@example.test", Reason: reason, Detail: "private-detail"})
		f, err := mcpOwnershipGap(row)
		if err != nil || f.Attributes["ownership_gap"] != reason || len(f.Attributes) != 2 || f.Attributes["status"] != "issued" {
			t.Errorf("bad ownership gap %s", reason)
		}
	}
	for _, tool := range []string{"rest_list_unowned_identities", "rest_list_ownership_conflicts", "rest_list_ownership_exceptions"} {
		view := mcpInventoryViews[tool]
		query, err := view.query(mcpCallRequest{})
		if err != nil || query["limit"] != "20" {
			t.Fatalf("unbounded default for %s", tool)
		}
		if _, err = view.query(mcpCallRequest{Query: map[string]string{"filter": "discarded"}}); err == nil {
			t.Fatal("silently dropped filter")
		}
	}
	for _, tc := range []struct{ tool, raw string }{
		{"rest_list_unowned_identities", `{"items":[{"identity_id":"x","status":"active","reason":"private-text"}]}`},
		{"rest_list_ownership_conflicts", `{"items":[{"id":"x","owner_id":"y","field":"environment"}]}`},
		{"rest_list_ownership_conflicts", `{"items":[{"id":"x","owner_id":"y","field":"private-field","current_attested":true}]}`},
		{"rest_list_ownership_exceptions", `{"items":[{"id":"x","identity_id":"y","granted_at":"2026-12-02T11:00:00Z","expires_at":"2026-12-02T12:00:00Z","revoked_at":"2026-12-02T11:11:00Z","active":true}]}`},
		{"rest_get_cmdb_reconcile_schedule", `{"coverage_status":"private-message"}`},
		{"rest_get_cmdb_reconcile_schedule", `{"configured":true,"coverage_status":"failed","last_attempt_at":"private-text"}`},
	} {
		if _, err := mcpInventoryResult(tc.tool, []byte(tc.raw)); err == nil {
			t.Errorf("accepted malformed %s result", tc.tool)
		}
	}
}

func TestMCPCMDBCarriesCoverageWithoutConnectionDetails(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 15, 0, 0, time.UTC)
	expected := 400
	s := store.CMDBReconcileSchedule{Enabled: true, InstanceURL: "https://private-host", TokenRef: "private-token", CIQuery: "private-query", IntervalSeconds: 600, CurrentSweepID: "private-sweep", AfterSysID: "private-cursor", LastAttemptAt: &now, SweepStartedAt: &now, ReadCount: 35, PagesCompleted: 2, ChangedCount: 5, RemovedCount: 1, ExpectedCount: &expected}
	for _, state := range []string{"in_progress", "failed", "complete", "paused", "not_started", "not_configured"} {
		switch state {
		case "failed":
			s.LastError = "private-error"
		case "complete":
			s.LastError = ""
			s.CoverageComplete = true
			s.LastRunAt = &now
			s.ReadCount = expected
			s.AfterSysID = ""
		case "paused":
			s.Enabled = false
		case "not_started":
			s = store.CMDBReconcileSchedule{Enabled: true, IntervalSeconds: 600}
		case "not_configured":
			s = store.CMDBReconcileSchedule{}
		}
		body, err := json.Marshal(cmdbScheduleFrom(s, state != "not_configured"))
		if err != nil {
			t.Fatal(err)
		}
		r, err := mcpInventoryResult("rest_get_cmdb_reconcile_schedule", body)
		if err != nil || len(r.Findings) != 1 || r.NextCursor != "" || r.Truncated {
			t.Fatal("a relay checkpoint is not an MCP page")
		}
		a := r.Findings[0].Attributes
		if a["coverage_status"] != state {
			t.Fatalf("lost state %s", state)
		}
		if state == "failed" && (a["has_error"] != "true" || a["pages_completed"] != "2" || a["read_count"] != "35" || a["expected_count"] != "400" || a["coverage_complete"] != "false" || a["last_run_at"] != "") {
			t.Fatal("lost partial coverage or implied a finished sweep")
		}
		if state == "complete" && (a["last_run_at"] != now.Format(time.RFC3339) || a["changed_count"] != "5" || a["removed_count"] != "1" || a["coverage_complete"] != "true") {
			t.Fatal("incomplete final report")
		}
		encoded, err := json.Marshal(r)
		if err != nil || strings.Contains(string(encoded), "private-") {
			t.Fatal("CMDB connection details escaped")
		}
	}
}
