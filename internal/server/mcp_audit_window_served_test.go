// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPAuditCoordinates(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	const other = "87c1ed97-01c7-4f23-8554-5a5a63a11e28"
	registerServedTenantID(t, h, other, "unrelated audit")
	reader := seedScopedToken(t, h.store, h.tenant, "audit:read")
	neighbor := seedScopedToken(t, h.store, other, "audit:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "certs:read")
	o, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "audit-coordinates-private", "private-team@example.test")
	if err != nil {
		t.Fatal(err)
	}
	id, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "internal-private.svc", OwnerID: o.ID})
	if err != nil {
		t.Fatal(err)
	}
	const tool = "rest_search_audit"
	const typ = "identity.created"
	query := map[string]string{"tool": "certificates", "type": typ, "window": "latest", "limit": "10"}
	code, body := aiReq(t, h, http.MethodGet, "/api/v1/audit/events?tool=certificates&type=identity.created&window=latest&limit=10", reader, nil)
	var source struct {
		Events []struct {
			Sequence uint64    `json:"sequence"`
			Time     time.Time `json:"time"`
			Data     struct {
				ID string `json:"id"`
			} `json:"data"`
		} `json:"events"`
	}
	if code != 200 || json.Unmarshal(body, &source) != nil || len(source.Events) != 1 || source.Events[0].Data.ID != id.ID {
		t.Fatalf("missing exact certificate identity in native history (HTTP %d)", code)
	}
	row := source.Events[0]
	call := func(token string, status int) mcpToolResult {
		t.Helper()
		code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, map[string]any{"query": query})
		if code != status {
			t.Fatalf("audit search HTTP %d, expected %d", code, status)
		}
		for _, private := range []string{o.ID, "private-team", "internal-private", "audit-coordinates-private", "readable_events"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatalf("copied private audit fields: %s in %s", private, raw)
			}
		}
		var got mcpToolResult
		if code == 200 && (len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || json.Unmarshal(raw, &got) != nil || got.Tool != tool || got.Sufficient == nil || !*got.Sufficient) {
			t.Fatal("invalid audit result")
		}
		return got
	}
	got := call(reader, 200)
	if len(got.Findings) != 1 || got.Findings[0].Attributes["event_type"] != typ || got.Findings[0].Attributes["sequence"] != strconv.FormatUint(row.Sequence, 10) || got.Findings[0].ObservedAt == nil || !got.Findings[0].ObservedAt.Equal(row.Time) {
		t.Fatal("MCP coordinates differ from native audit")
	}
	if attrs := got.Findings[0].Attributes; attrs["object_id"] != id.ID || attrs["object_kind"] != "identity" {
		t.Fatalf("the event is about %s %s, want identity %s", attrs["object_kind"], attrs["object_id"], id.ID)
	}
	if len(call(neighbor, 200).Findings) != 0 {
		t.Fatal("cross-tenant result")
	}
	call(restricted, 403)
	if row.Sequence <= 1 {
		t.Fatal("fixture lacks earlier history")
	}
	query["as_of"] = strconv.FormatUint(row.Sequence-1, 10)
	if len(call(reader, 200).Findings) != 0 {
		t.Fatal("audit view ignored historical boundary")
	}
	query["unsupported"] = "invalid"
	call(reader, 400)
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("audit read missing its own MCP record")
	}
}
