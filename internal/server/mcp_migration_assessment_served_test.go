// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPMigrationAssessmentScope(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	const other = "6442ae53-ccd3-41be-a2a0-541720616f96"
	const identity = "517b4757-8876-4300-9884-2ebb3ae535e8"
	registerServedTenantID(t, h, other, "other migration scope")
	reader := seedScopedToken(t, h.store, h.tenant, "graph:read")
	neighbor := seedScopedToken(t, h.store, other, "graph:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "owners:read")
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "workload", "private-team", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.srv.orch.EnsureIdentity(t.Context(), h.tenant, identity, store.Identity{
		Kind: store.KindX509Certificate, Name: "private-leaf.example.test", OwnerID: owner.ID, Attributes: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	const tool = "rest_assess_migration"
	for _, switching := range []bool{false, true} {
		args := map[string]any{"plan_id": "private-label", "require_full_trust": true, "revoke_predecessors": switching,
			"waves": []any{map[string]any{"id": "private-wave", "ordinal": 1, "members": []string{identity}}}}
		call := func(token string, want int) {
			t.Helper()
			code, data := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, map[string]any{"body": args})
			if code != want || bytes.Contains(data, []byte("private-")) {
				t.Fatalf("wanted status %d with no free-form data, got %d", want, code)
			}
			if code != 200 {
				return
			}
			direct, body := aiReq(t, h, http.MethodPost, "/api/v1/migrations/assess", token, args)
			var reference migration.Assessment
			var got mcpToolResult
			if direct != 200 || json.Unmarshal(body, &reference) != nil || len(reference.Waves) != 1 || reference.Members != 1 ||
				reference.Migratable != 0 || reference.RevokePredecessors != switching || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), data)) != 0 ||
				json.Unmarshal(data, &got) != nil || len(got.Findings) != 2 || got.Sufficient == nil || !*got.Sufficient {
				t.Fatalf("assessment mismatch: native status %d, waves %d, members %d, findings %d, switch %t", direct, len(reference.Waves), reference.Members, len(got.Findings), switching)
			}
			row := got.Findings[1].Attributes
			expected := "no_trust_store_observed"
			if token == reader {
				expected += ",no_deployment_target,no_verification_address"
			}
			if switching {
				expected += ",predecessor_not_revocable"
			}
			if row["identity_id"] != identity || row["blockers"] != expected || row["blocked"] != "true" {
				t.Fatal("wrong tenant, mode or member observations")
			}
		}
		call(reader, http.StatusOK)
		call(neighbor, http.StatusOK) // The graph cannot assume the absent identity has a known target or listener.
		call(restricted, http.StatusForbidden)
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing MCP read audit")
	}
}
