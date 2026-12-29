// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestMCPAgentPresence(t *testing.T) {
	const tool = "rest_list_agents"
	const id = "3a9eb2c4-5125-488c-a287-fe6050ca2552"
	const name = "private-endpoint"
	view, ok := mcpInventoryViews[tool]
	if !ok || !strings.Contains(view.usage, "query.name") || !strings.Contains(view.usage, "query.cursor") {
		t.Fatal("missing filtered agent view")
	}
	at := time.Date(2026, 12, 20, 1, 2, 3, 456, time.UTC)
	encode := func(x any) []byte {
		t.Helper()
		raw, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	project := func(q map[string]string, raw []byte) (mcpCallResponse, error) {
		req := mcpCallRequest{Query: q}
		normalized, err := view.query(req)
		if err != nil {
			return mcpCallResponse{}, err
		}
		req.Query = normalized
		return view.result(tool, req, raw)
	}
	for _, state := range []string{"online", "stale", "clock_skew", "offboarded", "unreported"} {
		online := state == "online"
		row := agentResponse{ID: id, Name: name, Status: "active", Version: "private-build", OffboardReason: "private-reason",
			Presence: agentPresenceResponse{State: state, Online: online, EvaluatedAt: at.Format(time.RFC3339Nano), Detail: "private-detail"}}
		got, err := project(map[string]string{"name": name, "limit": "1"}, encode(agentListResponse{Agents: []agentResponse{row}}))
		if err != nil || got.Sufficient == nil || !*got.Sufficient || got.Truncated || got.NextCursor != "" || len(got.Findings) != 1 ||
			strings.Contains(strings.ReplaceAll(string(encode(got)), name, ""), "private-") || strings.Contains(string(encode(got)), "active") {
			t.Fatalf("unsafe or incomplete %s page: %v", state, err)
		}
		f := got.Findings[0]
		// An agent is asked about by its name, so the name is there, as a quoted value.
		expected := map[string]string{"agent_id": id, "state": state, "online": strconv.FormatBool(online), "name": name, "quoted_fields": "name"}
		if f.Kind != "agent_presence" || f.FindingID != "agent_presence:"+id || !reflect.DeepEqual(f.Attributes, expected) ||
			f.ObservedAt == nil || !f.ObservedAt.Equal(at) || !reflect.DeepEqual(f.EvidenceIDs, []string{f.FindingID}) ||
			!reflect.DeepEqual(got.Citations, f.EvidenceIDs) {
			t.Fatalf("wrong %s evidence", state)
		}
	}
	cursor := encodeAgentCursor(store.Agent{ID: id, CreatedAt: at})
	valid := func() map[string]any {
		return map[string]any{"id": id, "name": name, "presence": map[string]any{
			"state": "stale", "online": false, "evaluated_at": at.Format(time.RFC3339Nano)}}
	}
	first, err := project(map[string]string{"limit": "1"}, encode(map[string]any{"agents": []any{valid()}, "next_cursor": cursor}))
	if err != nil || first.Sufficient == nil || *first.Sufficient || !first.Truncated || first.NextCursor != cursor {
		t.Fatalf("lost continuation: %v", err)
	}
	last, err := project(map[string]string{"cursor": cursor, "limit": "1"}, []byte(`{"agents":[]}`))
	if err != nil || last.Sufficient == nil || !*last.Sufficient || last.Truncated || last.NextCursor != "" || last.Findings == nil || len(last.Findings) != 0 {
		t.Fatalf("empty final page must be conclusive: %v", err)
	}
	for _, q := range []map[string]string{{"status": "active"}, {"name": ""}, {"name": " " + name}, {"name": name, "cursor": cursor}, {"cursor": "private-cursor"}} {
		if _, err := view.query(mcpCallRequest{Query: q}); err == nil {
			t.Error("accepted ambiguous selector")
		}
	}
	for _, raw := range []string{`{}`, `{"agents":null}`, `{"agents":[{}]}`, `{"agents":[],"next_cursor":"x"}`} {
		if _, err := project(nil, []byte(raw)); err == nil {
			t.Error("accepted malformed page")
		}
	}
	for _, edit := range []func(map[string]any, map[string]any){
		func(row, p map[string]any) { row["id"] = "private-id" },
		func(row, p map[string]any) { row["id"] = store.ZeroUUID },
		func(row, p map[string]any) { row["name"] = "other" },
		func(row, p map[string]any) { delete(p, "online") },
		func(row, p map[string]any) { p["online"] = true },
		func(row, p map[string]any) { p["state"] = "private-state" },
		func(row, p map[string]any) { delete(p, "evaluated_at") },
	} {
		row := valid()
		edit(row, row["presence"].(map[string]any))
		if _, err := project(map[string]string{"name": name}, encode(map[string]any{"agents": []any{row}})); err == nil {
			t.Error("accepted inconsistent presence")
		}
	}
	wrongCursor := encodeAgentCursor(store.Agent{ID: "871dcba4-a3de-4920-a48c-6cbf387af398", CreatedAt: at})
	for _, bad := range []string{"", wrongCursor, "private-text"} {
		if _, err := project(map[string]string{"limit": "1"}, encode(map[string]any{"agents": []any{valid()}, "next_cursor": bad})); err == nil {
			t.Error("accepted broken continuation")
		}
	}
	if _, err := project(nil, encode(map[string]any{"agents": []any{valid(), valid()}})); err == nil {
		t.Error("duplicate agent")
	}
}
