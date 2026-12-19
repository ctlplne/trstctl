// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPNotificationInbox(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 60 })
	ctx := t.Context()
	for _, name := range []string{"cart", "shipping", "stock"} {
		owner, err := h.srv.orch.CreateOwnerRecord(ctx, store.Owner{Kind: "team", TenantID: h.tenant, Name: "private-" + name, Email: "private-" + name + "@example.test", ApplicationID: name, Environment: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindSecret, Name: name, OwnerID: owner.ID}); err != nil {
			t.Fatal(err)
		}
		if _, err = h.srv.orch.QueueOwnershipReattestation(ctx, h.tenant, owner.ID, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	const other = "22222222-2222-4222-8222-222222222228"
	registerServedTenantID(t, h, other, "neighbor")
	reader := seedScopedToken(t, h.store, h.tenant, "notifications:read")
	neighbor := seedScopedToken(t, h.store, other, "notifications:read")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	const list = "rest_list_notifications"
	const one = "rest_get_notification"
	const api = "/api/v1/notifications"
	type page struct {
		mcpToolResult
		Next      string `json:"next_cursor"`
		Truncated bool   `json:"truncated"`
	}
	type row struct {
		ID     string `json:"id"`
		Owner  string `json:"owner_id"`
		ReadAt string `json:"read_at"`
		Status string `json:"status"`
	}
	call := func(token, tool string, query map[string]string, id string, want int) page {
		t.Helper()
		req := map[string]any{}
		if query != nil {
			req["query"] = query
		}
		if id != "" {
			req["path_params"] = map[string]string{"id": id}
		}
		code, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, req)
		var p page
		if code != want {
			t.Fatalf("%s HTTP %d, want %d", tool, code, want)
		}
		for _, restricted := range []string{"private-", "ownership-reattestation:", "@example.test", "owner_email", "idempotency_key", "escalation_recipients"} {
			if bytes.Contains(body, []byte(restricted)) {
				t.Fatalf("%s leaked restricted %s", tool, restricted)
			}
		}
		if want == 200 {
			if json.Unmarshal(body, &p) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 || p.Tool != tool || p.Sufficient == nil {
				t.Fatalf("%s missing structured evidence", tool)
			}
		} else if bytes.Contains(body, []byte("ownership.reattestation_requested")) {
			t.Fatal("restricted notification returned with an error")
		}
		return p
	}
	call(denied, list, nil, "", 403)
	call(reader, list, map[string]string{"q": "cart"}, "", 400)
	call(reader, list, map[string]string{"status": "madeup"}, "", 400)
	if p := call(neighbor, list, nil, "", 200); len(p.Findings) != 0 || !*p.Sufficient {
		t.Fatal("neighbor inbox should be empty")
	}
	seen := map[string]bool{}
	var cursor, first string
	for n := 0; n < 2; n++ {
		args := map[string]string{"limit": "2", "order": "desc"}
		endpoint := api + "?limit=2&order=desc"
		if cursor != "" {
			args["cursor"] = cursor
			endpoint += "&cursor=" + url.QueryEscape(cursor)
		}
		code, raw := aiReq(t, h, http.MethodGet, endpoint, reader, nil)
		var rest struct {
			Items []row  `json:"items"`
			Next  string `json:"next_cursor"`
		}
		if code != 200 || json.Unmarshal(raw, &rest) != nil || len(rest.Items) != 2-n {
			t.Fatalf("unexpected REST page %d HTTP %d size %d", n, code, len(rest.Items))
		}
		p := call(reader, list, args, "", 200)
		if p.Next != rest.Next || len(p.Findings) != len(rest.Items) || p.Truncated != (n == 0) || *p.Sufficient != (n == 1) {
			t.Fatal("lost notice or continuation")
		}
		for i, want := range rest.Items {
			f := p.Findings[i]
			if f.Kind != "notification" || f.FindingID != "notification:"+want.ID || seen[want.ID] || f.Attributes["owner_id"] != want.Owner || want.Owner == "" || f.Attributes["kind"] != notify.KindOwnershipReattestation || f.Attributes["notification_id"] != want.ID || f.Attributes["delivery_status"] == "" {
				t.Fatal("wrong notification, owner or delivery evidence")
			}
			seen[want.ID] = true
			if first == "" {
				first = want.ID
			}
			detail := call(reader, one, nil, want.ID, 200)
			if len(detail.Findings) != 1 || detail.Findings[0].FindingID != f.FindingID || detail.Findings[0].Attributes["read_at"] != "" {
				t.Fatal("inbox detail lost correspondence or marked the notification as read")
			}
			code, raw = aiReq(t, h, http.MethodGet, api+"/"+want.ID, reader, nil)
			var after row
			if code != 200 || json.Unmarshal(raw, &after) != nil || after.ReadAt != want.ReadAt || after.ID != want.ID {
				t.Fatal("MCP read changed the notification")
			}
		}
		cursor = rest.Next
	}
	if len(seen) != 3 {
		t.Fatal("incomplete inbox")
	}
	if p := call(reader, list, map[string]string{"status": "read"}, "", 200); len(p.Findings) != 0 {
		t.Fatal("read filter ignored")
	}
	call(denied, one, nil, first, 403)
	call(neighbor, one, nil, first, 404)
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing audit record")
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	call(reader, list, nil, "", 503)
}
