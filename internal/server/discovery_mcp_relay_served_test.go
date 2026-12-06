// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/discovery/mcpprobe"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
)

func TestServedRelayClosesAnInvalidMCPReportWithItsTarget(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "mcp-report-bound")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	target := "127.0.0.1:8443"
	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "mcp-report-bound", "kind": "network",
		"config": map[string]any{"targets": []string{target}, "segment": "mcp-report-bound", "allow_loopback": true,
			"mcp": true, "mcp_schemes": []string{"http"}},
	})
	if status != http.StatusCreated {
		t.Fatalf("create source: %d %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatal(err)
	}
	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok,
		map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("queue run: %d %s", status, body)
	}
	var run struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatal(err)
	}
	claimed, err := h.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{relay.KindDiscoveryRun}, Limit: 1})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim run: jobs=%d err=%v", len(claimed.Jobs), err)
	}
	job := claimed.Jobs[0]
	obs := mcpprobe.Observation{Endpoint: "http://" + target + "/mcp", Transport: "streamable-http",
		Auth: mcpprobe.AuthNone, ServerName: strings.Repeat("m", mcpprobe.MaxObservationTextBytes+1)}
	report := segmentscan.Report{Mode: segmentscan.ModeTLS, Targets: 1, Failed: 1,
		TargetResults: []segmentscan.TargetResult{{Target: target, Status: segmentscan.TargetFailed, Error: "unavailable"}},
		MCPFindings:   []segmentscan.MCPFinding{{Target: target, Fingerprint: obs.Fingerprint(), Observation: obs}}}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	response, err := h.client.ReportJobResult(t.Context(), h.report(t, job.JobID, job.Attempt,
		transport.JobOutcomeExecuted, string(encoded), "sha256:invalid-mcp-report"))
	if err != nil || response == nil || !response.Accepted {
		t.Fatalf("invalid MCP report was not closed: response=%+v err=%v", response, err)
	}
	result, err := h.store.GetDiscoveryRun(t.Context(), h.tenant, run.ID)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, target) ||
		!strings.Contains(result.Error, "invalid MCP observation") {
		t.Fatalf("failed run omitted its target: %+v err=%v", result, err)
	}
	var jobStatus string
	var retainedReceipts int
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(t.Context(), `SELECT status FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, agentJobRow(h.tenant, job.JobID)).Scan(&jobStatus); err != nil {
			return err
		}
		return tx.QueryRow(t.Context(),
			`SELECT count(*) FROM agent_job_receipts WHERE tenant_id=$1 AND job_id=$2 AND attempt=$3 AND state='verified' AND signature<>''`,
			h.tenant, agentJobRow(h.tenant, job.JobID), job.Attempt).Scan(&retainedReceipts)
	}); err != nil || jobStatus != "failed" || retainedReceipts != 1 {
		t.Fatalf("invalid report claim was not terminal with its signed receipt: status=%q receipts=%d err=%v", jobStatus, retainedReceipts, err)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("replay failed run: %v", err)
	}
	if replayed, err := h.store.GetDiscoveryRun(t.Context(), h.tenant, run.ID); err != nil ||
		replayed.Status != "failed" || !strings.Contains(replayed.Error, target) {
		t.Fatalf("replayed run lost its target failure: %+v err=%v", replayed, err)
	}
}

// TestServedNetworkDiscoveryFindsMCPServersAndARescanWritesNothingNewP7 (A20, A21,
// A22): a network discovery source with the MCP probe on, run by the bound relay,
// finds an MCP server on its declared range and records it as an MCP server finding
// with the authorization it requires; the probe sends no credential and the finding
// holds none. A rescan that observes the server unchanged records nothing (the
// finding is not seen again and no event is written); a changed server is recorded.
func TestServedNetworkDiscoveryFindsMCPServersAndARescanWritesNothingNewP7(t *testing.T) {
	var version atomic.Value
	version.Store("1.0.0")
	var credentials, requests atomic.Int64
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			credentials.Add(1)
		}
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"issues","version":%q}}}`,
			version.Load())
	}))
	defer mcpSrv.Close()
	target := strings.TrimPrefix(mcpSrv.URL, "http://")

	h := newDiscoveryRelayHarness(t, "mcp-lab")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "mcp-lab", "kind": "network",
		"config": map[string]any{"targets": []string{target}, "allow_loopback": true, "segment": "mcp-lab",
			"mcp": true, "mcp_schemes": []string{"http"}},
	})
	if status != http.StatusCreated {
		t.Fatalf("create source: %d %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatal(err)
	}
	sweep := func() {
		t.Helper()
		status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
		if status != http.StatusCreated {
			t.Fatalf("start run: %d %s", status, body)
		}
		executeNextDiscoveryRelayJob(t, h)
	}
	type finding struct {
		Kind        string          `json:"kind"`
		Ref         string          `json:"ref"`
		Fingerprint string          `json:"fingerprint"`
		RiskScore   int             `json:"risk_score"`
		SeenCount   int             `json:"seen_count"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	mcpFindings := func() []finding {
		t.Helper()
		status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/findings?kind=mcp_server&source_kind=network", tok, nil)
		if status != http.StatusOK {
			t.Fatalf("list findings: %d %s", status, body)
		}
		var page struct {
			Items []finding `json:"items"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatalf("decode findings: %v (%s)", err, body)
		}
		return page.Items
	}

	sweep()
	got := mcpFindings()
	if len(got) != 1 || got[0].Ref != mcpSrv.URL+"/mcp" || got[0].RiskScore != 80 || got[0].SeenCount != 1 {
		t.Fatalf("findings after the first sweep = %+v", got)
	}
	var meta map[string]any
	if err := json.Unmarshal(got[0].Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta["auth"] != "none" || meta["server_name"] != "issues" || meta["server_version"] != "1.0.0" ||
		meta["transport"] != "streamable-http" || meta["credential_values"] != "not_collected" || meta["segment"] != "mcp-lab" {
		t.Fatalf("finding metadata = %v", meta)
	}

	sweep()
	if again := mcpFindings(); len(again) != 1 || again[0].SeenCount != 1 || again[0].Fingerprint != got[0].Fingerprint {
		t.Fatalf("an unchanged rescan recorded the endpoint again: %+v", again)
	}

	version.Store("1.1.0")
	sweep()
	changed := mcpFindings()
	if len(changed) != 2 {
		t.Fatalf("a changed server was not recorded: %+v", changed)
	}
	if credentials.Load() != 0 {
		t.Fatalf("the probe sent %d credentials", credentials.Load())
	}
	if requests.Load() == 0 {
		t.Fatal("the server was never probed")
	}
}
