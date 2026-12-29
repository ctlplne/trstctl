// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantnames"
)

// The lifecycle transaction can commit just before the additional MCP audit
// append fails. A caller must be able to retry the same operation safely.
func TestServedMCPWriteAuditOutageAndReplay(t *testing.T) {
	var refuse, refuseRead atomic.Bool
	var failed, recorded atomic.Int32
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		durable := audit.NewAuditor(d.Log)
		sink := auditsink.AuditorFunc(func(ctx context.Context, kind, tenant string, data []byte) error {
			if kind == "mcp.tool.rest" && refuseRead.Load() {
				return errors.New("test read audit temporarily unavailable")
			}
			if kind == "mcp.tool.write" && refuse.Load() {
				failed.Add(1)
				return errors.New("test audit temporarily unavailable")
			}
			err := durable.Audit(ctx, kind, tenant, data)
			if kind == "mcp.tool.write" && err == nil {
				recorded.Add(1)
			}
			return err
		})
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"example.test"}}
		d.APIOptions = append(d.APIOptions, api.WithAISurface(api.AISurfaceBackend{Audit: sink, MCPIdentity: d.AIMCPIdentity, MCPWriteTools: true}))
	})
	token := seedScopedToken(t, h.store, h.tenant, "graph:read", "identities:read", "identities:write", "certs:request", "certs:issue")
	for _, tc := range []struct {
		tool          string
		before, after orchestrator.State
	}{
		{"issue_certificate", orchestrator.StateRequested, orchestrator.StateIssued},
		{"rotate_certificate", orchestrator.StateDeployed, orchestrator.StateRenewing},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			id := mcpGateIdentity(t, h, "receipt-"+string(tc.after), tc.before).ID
			key := "mcp-receipt-" + id
			args := map[string]any{"identity_id": id, "reason": "verify an audited retry"}
			if tc.before == orchestrator.StateRequested {
				args["csr_pem"] = mcpGateCSR(t, id+".mcp-gate.example.test")
			}
			call := func() (int, []byte) {
				return doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, token, key, args)
			}
			count := func() int {
				t.Helper()
				n := 0
				err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
					rows, err := h.store.ListIdentityTransitions(t.Context(), tx, h.tenant, id)
					for _, row := range rows {
						if row.ToState == string(tc.after) {
							n++
						}
					}
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
			beforeFail, beforeOK := failed.Load(), recorded.Load()
			refuse.Store(true)
			status, body := call()
			if status != 503 || failed.Load() != beforeFail+1 || recorded.Load() != beforeOK || bytes.Contains(body, []byte("write_queued")) || bytes.Contains(body, []byte(`"outcome":"queued"`)) {
				t.Fatalf("write audit failure: HTTP %d, failed appends %d", status, failed.Load()-beforeFail)
			}
			if count() != 1 {
				t.Fatal("test did not reach the committed transition before the MCP audit failure")
			}
			refuse.Store(false)
			status, body = call()
			var result mcpWriteResult
			if status != 200 || json.Unmarshal(body, &result) != nil || result.Outcome != "queued" || result.IdentityID != id || recorded.Load() != beforeOK+1 || count() != 1 {
				t.Fatalf("same-key replay: HTTP %d, durable receipts %d, transitions %d", status, recorded.Load()-beforeOK, count())
			}
			if tc.before == orchestrator.StateRequested {
				read := map[string]any{"path_params": map[string]string{"id": id}, "query": map[string]string{"request_key": key}}
				const path = "/api/v1/mcp/tools/rest_get_identity_issuance_result"
				status, body = aiReq(t, h, http.MethodPost, path, token, read)
				if status != http.StatusForbidden || bytes.Contains(body, []byte(id)) {
					t.Fatalf("issuer without certs:read fetched the result: %d", status)
				}
				const other = "22222222-2222-4222-8222-222222222226"
				registerServedTenantID(t, h, other, "unrelated tenant")
				neighbor := seedScopedToken(t, h.store, other, "certs:read")
				status, body = aiReq(t, h, http.MethodPost, path, neighbor, read)
				if status != http.StatusNotFound || bytes.Contains(body, []byte(id)) {
					t.Fatalf("cross-tenant issuance result: %d", status)
				}
				reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
				refuseRead.Store(true)
				status, body = aiReq(t, h, http.MethodPost, path, reader, read)
				if status != http.StatusServiceUnavailable || bytes.Contains(body, []byte("identity:"+id)) {
					t.Fatalf("read result without audit: %d", status)
				}
				refuseRead.Store(false)
				status, body = aiReq(t, h, http.MethodPost, path, reader, read)
				if status != 200 || !bytes.Contains(body, []byte("identity:"+id)) || bytes.Contains(body, []byte(key)) || bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
					t.Fatalf("guarded issuance read after recovery: HTTP %d", status)
				}
			}
		})
	}
	if !h.hasEvent(t, "mcp.tool.write") {
		t.Fatal("write audit event missing from real log")
	}
}
