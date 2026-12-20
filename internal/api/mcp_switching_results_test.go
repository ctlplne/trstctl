// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMCPSwitchingResults(t *testing.T) {
	const id = "77553427-eeee-434f-8476-368d6b1eea73"
	const waveID = "9dab55fe-cd97-408d-ac5d-4583885509a1"
	const hidden = "private-import-fixture"
	const rawFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	encode := func(in any) json.RawMessage {
		t.Helper()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	page := func(row any) map[string]any { return map[string]any{"items": []any{row}} }
	now := time.Now().UTC()
	totals := map[string]int{"expired": 1, "withheld": 1}
	preview := switchingImportPreview{Rows: 2, Counts: totals, Applications: []string{hidden}, Digest: "sha256:" + rawFP}
	record := switchingImportView{ID: id, Name: hidden, Status: "completed", RowsTotal: 2, RowsRecorded: 2, RowsApplied: 1, Counts: totals, CreatedAt: now, CreatedBy: hidden, PreviewDigest: preview.Digest}
	row := switchingImportRowView{Row: 3, Outcome: "expired", OwnerEmail: hidden, Reason: hidden, WatchDetail: hidden, Endpoints: []string{hidden}, Fingerprint: rawFP}
	wave := switchingWaveView{ID: waveID, ImportID: id, Status: "rolled_back", Rows: []switchingWaveRowView{{Row: 3, RenewalPaused: true, WatchStatus: "serves_other", ImportedFingerprint: rawFP, TargetID: hidden}}, CreatedAt: now, RollbackReason: hidden}
	plan := switchingWavePreview{ImportID: id, Name: hidden, Rows: []switchingWaveRowPlan{}, StopRenewing: []string{}, Excluded: []switchingWaveExcluded{{Row: 3, Reason: hidden}}, Digest: preview.Digest}
	byID := mcpCallRequest{Subject: id}
	list := mcpCallRequest{PathParams: map[string]string{"id": id}, Query: map[string]string{"limit": "1", "after": "1", "outcome": "expired"}}
	previewArgs := mcpCallRequest{Body: encode(map[string]string{"export": hidden})}
	planArgs := mcpCallRequest{Subject: id, Body: encode(map[string]any{"name": hidden, "assignments": []any{map[string]any{"target_id": hidden, "row_number": 3}}})}
	for _, tc := range []struct {
		tool        string
		args        mcpCallRequest
		payload     any
		field, want string
		more        bool
	}{
		{"rest_preview_switching_import", previewArgs, preview, "withheld", "1", false},
		{"rest_list_switching_imports", mcpCallRequest{Query: map[string]string{"limit": "1"}}, page(record), "rows_applied", "1", true},
		{"rest_get_switching_import", byID, record, "status", "completed", false},
		{"rest_list_switching_import_rows", list, map[string]any{"items": []any{row}, "next_after": "3"}, "outcome", "expired", true},
		{"rest_preview_switching_wave", planArgs, plan, "excluded", "1", false},
		{"rest_list_switching_waves", byID, page(wave), "status", "rolled_back", false},
		{"rest_get_switching_wave", mcpCallRequest{Subject: waveID}, wave, "renewals_paused", "1", false},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			view, ok := mcpInventoryViews[tc.tool]
			if !ok || view.usage == "" {
				t.Fatal("missing documented projection")
			}
			query, err := view.query(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			tc.args.Query = query
			got, err := view.result(tc.tool, tc.args, encode(tc.payload))
			if err != nil || len(got.Findings) != 1 || got.Findings[0].Attributes[tc.field] != tc.want || got.Sufficient == nil || *got.Sufficient == tc.more || got.Truncated != tc.more {
				t.Fatalf("wrong or missing %s result: %v", tc.field, err)
			}
			if tc.tool == "rest_list_switching_import_rows" && got.NextCursor != "3" {
				t.Fatal("missing row continuation")
			}
			if strings.HasPrefix(tc.tool, "rest_preview") && !strings.Contains(got.Text, "preview_digest") {
				t.Fatal("missing instructions for independent review")
			}
			for _, s := range []string{hidden, rawFP} {
				if bytes.Contains(encode(got), []byte(s)) {
					t.Fatal("private material reached a result")
				}
			}
		})
	}
	rows := mcpInventoryViews["rest_list_switching_import_rows"]
	for _, query := range []map[string]string{{"outcome": " "}, {"watch_status": ""}, {"cursor": "3"}, {"limit": "1001"}, {"after": "-1"}, {"bogus": "true"}} {
		if _, err := rows.query(mcpCallRequest{Subject: id, Query: query}); err == nil {
			t.Error("unsupported filter would broaden the page")
		}
	}
	for _, bad := range []any{
		map[string]any{"items": []any{row}, "next_after": "4"},
		map[string]any{"items": []any{map[string]any{"row_number": 4, "outcome": "withheld"}}, "next_after": "4"},
		map[string]any{"items": []any{map[string]any{"row_number": 1, "outcome": "expired"}}, "next_after": "1"},
		map[string]any{"items": []any{map[string]any{"row_number": 2, "outcome": "expired", "watch_status": hidden}}, "next_after": "2"},
	} {
		if _, err := rows.result("rest_list_switching_import_rows", list, encode(bad)); err == nil {
			t.Error("unsafe or mismatched page accepted")
		}
	}
	detail := mcpInventoryViews["rest_get_switching_wave"]
	for _, n := range []int{-2, -1, 0, 3} {
		sample := wave
		if n != -2 {
			sample.Withdrawn = &n
		}
		page, err := detail.result("rest_get_switching_wave", mcpCallRequest{Subject: waveID}, encode(sample))
		if n == -1 {
			if err == nil {
				t.Fatal("negative withdrawal count accepted")
			}
			continue
		}
		if err != nil || len(page.Findings) != 1 {
			t.Fatalf("rollback history: %v", err)
		}
		val, present := page.Findings[0].Attributes["deploys_withdrawn"]
		if n == -2 && (present || !strings.Contains(page.Text, "no withdrawal count")) || n >= 0 && (!present || val != fmt.Sprint(n)) {
			t.Fatalf("rollback count %d became %q", n, val)
		}
	}
	history := make([]switchingWaveView, 101)
	for i := range history {
		history[i] = wave
		history[i].ID = fmt.Sprintf("9dab55fe-cd97-408d-ac5d-%012d", i+1)
	}
	listWaves := mcpInventoryViews["rest_list_switching_waves"]
	capped, err := listWaves.result("rest_list_switching_waves", byID, encode(map[string]any{"items": history}))
	if err != nil || len(capped.Findings) != 100 || !capped.Truncated || capped.Sufficient == nil || *capped.Sufficient {
		t.Fatal("large wave history presented as complete")
	}
	pending := wave
	pending.Status, pending.Preparing, pending.CanResume = "cut_over", true, true
	result, err := listWaves.result("rest_list_switching_waves", byID, encode(page(pending)))
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Attributes["preparing"] != "true" || result.Findings[0].Attributes["can_resume"] != "true" {
		t.Fatal("incomplete transfer not identified")
	}
	planned := plan
	planned.Excluded = []switchingWaveExcluded{}
	planned.Rows = []switchingWaveRowPlan{{Row: 3, Target: switchingWaveTarget{ID: hidden}, ApprovalRequired: true, ImportedFingerprint: rawFP}}
	planned.StopRenewing = []string{rawFP}
	previewWave := mcpInventoryViews["rest_preview_switching_wave"]
	counts, err := previewWave.result("rest_preview_switching_wave", planArgs, encode(planned))
	if err != nil || len(counts.Findings) != 1 || counts.Findings[0].Attributes["approvals_required"] != "1" ||
		bytes.Contains(encode(counts), []byte(hidden)) || bytes.Contains(encode(counts), []byte(rawFP)) {
		t.Fatal("incorrect or overly broad transfer summary")
	}
	planned.Rows[0].Target.ID = waveID
	if _, err := previewWave.result("rest_preview_switching_wave", planArgs, encode(planned)); err == nil {
		t.Error("included unrelated target in transfer count")
	}
	record.ID = waveID
	if _, err := mcpInventoryViews["rest_get_switching_import"].result("rest_get_switching_import", byID, encode(record)); err == nil {
		t.Error("wrong import accepted")
	}
	preview.Counts[hidden] = 1
	if _, err := mcpInventoryViews["rest_preview_switching_import"].result("rest_preview_switching_import", previewArgs, encode(preview)); err == nil {
		t.Error("unrecognized outcome accepted")
	}
	plan.Excluded[0].Row = 4
	if _, err := mcpInventoryViews["rest_preview_switching_wave"].result("rest_preview_switching_wave", planArgs, encode(plan)); err == nil {
		t.Error("unrequested transfer row accepted")
	}
	wave.Status = hidden
	if _, err := mcpInventoryViews["rest_get_switching_wave"].result("rest_get_switching_wave", mcpCallRequest{Subject: waveID}, encode(wave)); err == nil {
		t.Error("unknown handoff status accepted")
	}
}
