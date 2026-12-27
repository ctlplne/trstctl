// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPAuditEvidenceIsBoundedAndPublic(t *testing.T) {
	const tool = "rest_search_audit"
	v, ok := mcpInventoryViews[tool]
	if !ok || v.scoped == nil {
		t.Fatal("audit search still returns only a receipt")
	}
	q, err := v.query(mcpCallRequest{})
	if err != nil || q["limit"] != "50" {
		t.Fatal("audit window needs a default limit")
	}
	for _, query := range []map[string]string{{"as_of": "0"}, {"type": " , "}, {"type": "identity.revoked,"}, {"tool": "  "}, {"format": "jws"}, {"limit": "101"}, {"limit": "0"}, {"limit": "NaN"}, {"unknown": "1"}} {
		if _, err = v.query(mcpCallRequest{Query: query}); err == nil {
			t.Fatalf("accepted invalid audit query %v", query)
		}
	}
	req := mcpCallRequest{Query: map[string]string{"tool": "certificates", "type": "approval.decision.recorded,identity.revoked", "as_of": "406", "window": "latest", "limit": "2"}}
	q, err = v.query(req)
	if err != nil || len(q) != len(req.Query) {
		t.Fatal("lost audit filters")
	}
	for k, val := range req.Query {
		if q[k] != val {
			t.Fatal("changed audit filter", k)
		}
	}
	const raw = `{"count":2,"events":[{"sequence":404,"time":"2026-12-20T09:08:11.123456Z","type":"approval.decision.recorded","actor":{"subject":"PRIVATE-ACTOR"},"data":{"value":"PRIVATE-DATA"}},{"sequence":406,"time":"2026-12-20T09:08:15Z","type":"identity.revoked","hash":"PRIVATE-HASH"}],"readable_events":[{"data":{"value":"PRIVATE-COMPANION"}}]}`
	got, err := v.result(tool, req, []byte(raw))
	if err != nil || len(got.Findings) != 2 || got.Sufficient == nil || *got.Sufficient || !got.Truncated || len(got.Citations) != 2 {
		t.Fatalf("unexpected result: %v", err)
	}
	if got.Findings[0].FindingID != "audit_event:406" || got.NextCursor != "403" {
		t.Fatalf("the newest is not first, or the older ones cannot be read: %q", got.NextCursor)
	}
	f := got.Findings[1]
	if f.Attributes["sequence"] != "404" || f.Attributes["event_type"] != "approval.decision.recorded" || f.ObservedAt == nil || f.ObservedAt.Nanosecond() != 123456000 || got.Findings[0].FindingID != "audit_event:406" {
		t.Fatal("wrong audit coordinates")
	}
	data, err := json.Marshal(got)
	if err != nil || strings.Contains(string(data), "PRIVATE-DATA") || strings.Contains(string(data), "PRIVATE-HASH") || strings.Contains(string(data), "PRIVATE-COMPANION") {
		t.Fatal("forwarded private audit evidence")
	}
	// The actor is a name the assistant needs, as a quoted field.
	if f.Attributes["actor"] != "PRIVATE-ACTOR" || f.Attributes["quoted_fields"] != "actor" {
		t.Fatalf("the actor is not a quoted field: %v", f.Attributes)
	}
	for _, bad := range []string{
		`{}`, `{"count":0,"events":null}`, `{"events":[]}`,
		strings.Replace(raw, `"count":2`, `"count":1`, 1),
		strings.Replace(raw, "406", "407", 1), strings.Replace(raw, "406", "404", 1),
		strings.Replace(raw, "identity.revoked", "identity.created", 1),
		strings.Replace(raw, "2026-12-20T09:08:15Z", "", 1),
	} {
		if _, err := v.result(tool, req, []byte(bad)); err == nil {
			t.Fatal("accepted malformed, conflicting or out-of-scope evidence")
		}
	}
	req.Query["limit"] = "1"
	if _, err = v.result(tool, req, []byte(raw)); err == nil {
		t.Fatal("more records than requested")
	}
	got, err = v.result(tool, mcpCallRequest{}, []byte(`{"count":0,"events":[]}`))
	if err != nil || len(got.Findings) != 0 || got.Truncated || got.Sufficient == nil || !*got.Sufficient {
		t.Fatal("valid empty window lost")
	}
	got, err = v.result(tool, mcpCallRequest{}, []byte(`{"count":1,"events":[{"type":"PRIVATE-TYPE","time":"2026-12-20T09:08:11Z","sequence":8}]}`))
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Attributes["event_type"] != "uncatalogued" {
		t.Fatal("unknown type exposed")
	}
	data, err = json.Marshal(got)
	if err != nil || strings.Contains(string(data), "PRIVATE-TYPE") {
		t.Fatal("untrusted event name was echoed")
	}
}

// Without a window the newest events are read, a cursor reads the ones before them, and a
// call of the assistant interface names its tool and route.
func TestAssistantAuditSearchReadsNewestFirstWithToolAndRoute(t *testing.T) {
	query := map[string]string{"cursor": "403"}
	mcpAuditDefaults("rest_search_audit", query)
	if query["window"] != "latest" || query["as_of"] != "403" || query["cursor"] != "" {
		t.Fatalf("query = %v", query)
	}
	got, err := mcpAuditWindow("rest_search_audit", mcpCallRequest{}, []byte(`{"count":1,"events":[{"sequence":7,"type":"mcp.tool.rest","time":"2026-12-20T09:08:15Z","data":{"tool":"rest_list_certificates","method":"GET","path":"/api/v1/certificates","status":200}}]}`))
	if err != nil || got.Findings[0].Attributes["tool"] != "rest_list_certificates" || got.Findings[0].Attributes["route"] != "GET /api/v1/certificates" {
		t.Fatalf("the call does not name its tool and route: %v %+v", err, got.Findings)
	}
}
