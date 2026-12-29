// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPRehearsalRequiresApprovalForEachRevision(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		// Exercise two proposals, their pending retry, execution and a receipt
		// replay in one bounded caller window. The sixth call must be refused.
		d.AIRateMax = 5
	})
	author := seedScopedTokenSubject(t, h.store, h.tenant, "scenario-author", "incidents:read", "incidents:write", "connectors:write")
	lead := seedScopedTokenSubject(t, h.store, h.tenant, "game-day-lead", "incidents:read", "incidents:game-day")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "independent-reviewer", "*")
	target := servedCreateID(t, h, author, "mocked-target", "/api/v1/connectors/targets", map[string]any{
		"name": "standby", "connector": "f5", "enabled": false, "config": map[string]any{"endpoint": "https://127.0.0.1:9443", "partition": "Common", "environment": "staging"},
	})
	const base = "/api/v1/rehearsals/scenarios"
	const op = "/api/v1/mcp/tools/rest_start_rehearsal_run"
	var id string
	revise := func(ref string, want int) {
		t.Helper()
		scenario := map[string]any{
			"name": "Isolated outage", "kind": "target_outage",
			"candidate": map[string]any{"kind": "target", "ref": target},
			"data_set":  map[string]any{"kind": "scrubbed_failure", "failure": map[string]any{"source": "outbox_dead_letter", "ref": ref, "code": "connect_timeout"}},
			"steps":     []map[string]any{{"action": "deliver_to_unreachable_target", "target": target, "expect": "retried_with_backoff"}},
		}
		method, path, status := http.MethodPost, base, http.StatusCreated
		if id != "" {
			method, path, status = http.MethodPut, base+"/"+id, http.StatusOK
		}
		code, raw := doBearer(t, h.ts, method, path, author, "save-"+ref, scenario)
		var saved struct {
			ID       string
			Revision int
		}
		if code != status || json.Unmarshal(raw, &saved) != nil || saved.ID == "" || saved.Revision != want || (id != "" && saved.ID != id) {
			t.Fatalf("scenario save HTTP %d, revision %d, want %d", code, saved.Revision, want)
		}
		id = saved.ID
	}
	revise("fixture-one", 1)
	run := func(want int) string {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, op, lead, "same-call", map[string]any{"path_params": map[string]string{"id": id}, "body": map[string]string{"mode": "mocked_rehearsal"}})
		var result struct {
			ApprovalID string `json:"approval_request_id"`
		}
		if code != want || json.Unmarshal(raw, &result) != nil || (result.ApprovalID != "") != (want == http.StatusAccepted) {
			t.Fatalf("rehearsal HTTP %d, want %d with matching approval state", code, want)
		}
		return result.ApprovalID
	}
	approve := func(request string, revision int) {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
		var q struct {
			Items []struct {
				mcpReviewRow
				Version string `json:"target_version"`
			}
		}
		if code != http.StatusOK || json.Unmarshal(raw, &q) != nil || len(q.Items) != 1 || q.Items[0].ID != request {
			t.Fatalf("expected one matching pending review, HTTP %d", code)
		}
		row := q.Items[0]
		if row.Version != strconv.Itoa(revision) || !strings.Contains(row.ResourceName, id) || !strings.Contains(row.ResourceName, "mocked_rehearsal") || strings.Contains(string(raw), "fixture-") {
			t.Errorf("review must identify the scenario, revision %d and mode without copying private data", revision)
		}
		code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+request+"/approvals", reviewer, "review-"+request, map[string]any{"intent_digest": row.IntentDigest})
		if code != http.StatusOK {
			t.Fatalf("review HTTP %d", code)
		}
	}
	runs := func(count int) {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodGet, base+"/"+id+"/runs", author, "", nil)
		var found struct {
			Items []struct {
				Revision     int `json:"scenario_revision"`
				Mode, Status string
			} `json:"runs"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &found) != nil || len(found.Items) != count {
			t.Fatalf("listed %d runs, want %d (HTTP %d)", len(found.Items), count, code)
		}
		if count == 1 && (found.Items[0].Revision != 2 || found.Items[0].Mode != "mocked_rehearsal" || found.Items[0].Status != "completed") {
			t.Fatal("the only completed run must be the approved second revision")
		}
	}
	first := run(http.StatusAccepted)
	approve(first, 1)
	revise("fixture-two", 2)
	second := run(http.StatusAccepted)
	if second == first || run(http.StatusAccepted) != second {
		t.Fatal("a revised scenario needs its own stable review")
	}
	runs(0)
	if h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatal("an outdated approval was spent")
	}
	approve(second, 2)
	run(http.StatusCreated)
	runs(1)
	revise("fixture-three", 3)
	// A completed receipt is final. A retry must not launch or queue revision 3.
	run(http.StatusCreated)
	code, _ := doBearer(t, h.ts, http.MethodPost, op, lead, "above-budget", map[string]any{"path_params": map[string]string{"id": id}, "body": map[string]string{"mode": "mocked_rehearsal"}})
	if code != http.StatusTooManyRequests {
		t.Errorf("extra rehearsal call HTTP %d, want 429", code)
	}
	runs(1)
}
