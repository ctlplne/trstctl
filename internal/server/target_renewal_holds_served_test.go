// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Rollback candidate selection reads a bounded sample of active bindings. The
// operator needs every outstanding renewal hold, including later bindings.
func TestServedTargetRenewalHoldsBeyondFirstFiftyBindings(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "workload", "renewal hold evaluation", "")
	if err != nil {
		t.Fatal(err)
	}
	createTarget := func(name string) string {
		t.Helper()
		target, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{Name: name, Type: "nginx", Enabled: true, Config: json.RawMessage(`{"verify_address":"127.0.0.1:9443"}`)})
		if err != nil {
			t.Fatal(err)
		}
		return target.ID
	}
	a, b := createTarget("one"), createTarget("two")
	create := func(i int, target string, issued bool) string {
		t.Helper()
		attrs, err := json.Marshal(map[string]string{"deployment_target_id": target, "connector": "nginx"})
		if err != nil {
			t.Fatal(err)
		}
		ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: fmt.Sprintf("bound-%03d.example.test", i), OwnerID: owner.ID, Attributes: attrs})
		if err != nil {
			t.Fatal(err)
		}
		if issued {
			if err := h.srv.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "synthetic issuance"); err != nil {
				t.Fatal(err)
			}
		}
		return ident.ID
	}
	hold := func(id, target string) {
		t.Helper()
		if err := h.srv.orch.PauseIdentityRenewal(ctx, h.tenant, id, target, "operator rollback"); err != nil {
			t.Fatal(err)
		}
	}
	first := create(0, a, true)
	for i := 1; i < 50; i++ {
		create(i, a, true)
	}
	last := create(50, a, true)
	sibling := create(51, b, true)
	requested := create(52, a, false)
	hold(first, a)
	hold(last, a)
	hold(sibling, b)
	hold(requested, a)
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "owners:read")
	const neighbor = "37c4ce59-bc38-40c6-b679-4cf07ad2d74e"
	registerServedTenantID(t, h, neighbor, "separate estate")
	other := seedScopedToken(t, h.store, neighbor, "connectors:read")
	expect := func(id string, want ...string) {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/connectors/targets/"+id, tok, nil)
		var detail struct {
			ID     string   `json:"id"`
			Paused []string `json:"renewal_paused_identities"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &detail) != nil || detail.ID != id {
			t.Fatalf("target read failed: HTTP %d", code)
		}
		slices.Sort(want)
		if !slices.Equal(detail.Paused, want) {
			t.Fatalf("expected %d held renewals, found %d (last binding included: %v)", len(want), len(detail.Paused), slices.Contains(detail.Paused, last))
		}
		status, payload := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_get_connector_target", tok, map[string]any{"path_params": map[string]string{"id": id}})
		var result mcpToolResult
		if status != 200 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), payload)) != 0 || json.Unmarshal(payload, &result) != nil || len(result.Findings) != 1 || result.Sufficient == nil || !*result.Sufficient {
			t.Fatalf("target tool failed: HTTP %d", status)
		}
		attrs := result.Findings[0].Attributes
		if attrs["target_id"] != id || attrs["paused_identities"] != strconv.Itoa(len(want)) || attrs["rollback_ready"] != "false" || attrs["rollback_model"] != "host" {
			t.Fatal("target tool lost operator hold or rollback state")
		}
	}
	expect(a, first, last)
	expect(b, sibling)
	if err := h.srv.orch.ResumeIdentityRenewal(ctx, h.tenant, first, a); err != nil {
		t.Fatal(err)
	}
	expect(a, last)
	if err := h.srv.orch.ResumeIdentityRenewal(ctx, h.tenant, last, a); err != nil {
		t.Fatal(err)
	}
	expect(a)
	expect(b, sibling)
	for _, check := range []struct {
		token  string
		status int
	}{{other, 404}, {restricted, 403}} {
		code, _ := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_get_connector_target", check.token, map[string]any{"path_params": map[string]string{"id": a}})
		if code != check.status {
			t.Fatalf("wrong target scope: HTTP %d, want %d", code, check.status)
		}
	}
	var page struct {
		Findings []mcpFinding `json:"findings"`
		Next     string       `json:"next_cursor"`
	}
	for n, want := range []string{a, b} {
		q := map[string]string{"limit": "1"}
		if n == 1 {
			q["cursor"] = page.Next
		}
		code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_list_connector_targets", tok, map[string]any{"query": q})
		page.Next = ""
		if code != 200 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || json.Unmarshal(raw, &page) != nil || len(page.Findings) != 1 || page.Findings[0].Attributes["target_id"] != want || (page.Next != "") != (n == 0) {
			t.Fatalf("bad target page %d: HTTP %d", n+1, code)
		}
	}
	// A previously valid position that disappears must not restart the
	// operator's review, hide later targets or recommend retrying forever.
	transient := createTarget("three")
	lastTarget := createTarget("four")
	pageOf := func(limit, cursor string) (int, []byte) {
		t.Helper()
		q := map[string]string{"limit": limit}
		if cursor != "" {
			q["cursor"] = cursor
		}
		return aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_list_connector_targets", tok, map[string]any{"query": q})
	}
	code, raw := pageOf("3", "")
	if code != 200 || json.Unmarshal(raw, &page) != nil || len(page.Findings) != 3 || page.Findings[2].Attributes["target_id"] != transient || page.Next == "" {
		t.Fatalf("missing third target or its continuation: HTTP %d", code)
	}
	lost := page.Next
	if err := h.srv.orch.DeleteDeploymentTarget(ctx, h.tenant, transient); err != nil {
		t.Fatal(err)
	}
	code, raw = pageOf("3", lost)
	if code != http.StatusBadRequest || !bytes.Contains(raw, []byte("restart at the first page")) || bytes.Contains(raw, []byte(lost)) || bytes.Contains(raw, []byte(transient)) {
		t.Fatalf("stale position must give a scoped restart instruction: HTTP %d", code)
	}
	page.Next = ""
	code, raw = pageOf("3", "")
	if code != 200 || json.Unmarshal(raw, &page) != nil || len(page.Findings) != 3 || page.Findings[2].Attributes["target_id"] != lastTarget || page.Next != "" {
		t.Fatalf("restart must recover the final target: HTTP %d", code)
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing MCP access event")
	}
}
