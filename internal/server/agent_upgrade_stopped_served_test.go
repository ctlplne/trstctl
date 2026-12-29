// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A paused rollout takes back every order that no machine has handed over,
// also one without maintenance windows.
func TestServedPausedRolloutTakesBackAnOrderWithoutWindows(t *testing.T) {
	ctx := context.Background()
	publisher, signedArtifact := signedUpgradeFixture(t)
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{"agent.upgrade"}, publisher)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "1.0.0", Status: "active"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:write", "agents:relay.grant")
	post := func(path, key string, body map[string]any, want int) {
		t.Helper()
		if status, got := secretsReqKey(t, h.servedHarness, http.MethodPost, path, tok, key, body); status != want {
			t.Fatalf("%s: %d %s", path, status, got)
		}
	}
	post("/api/v1/agents/upgrade-ring", "ring-stop", map[string]any{"agent_id": agentRowID(h.tenant, h.agent), "ring": "canary"}, http.StatusOK)
	post("/api/v1/agents/upgrade-campaign", "campaign-stop", map[string]any{
		"target_version": "2.0.0",
		"artifacts":      []map[string]any{signedArtifact("https://dl.example/agent-2.0.0", strings.Repeat("ab", 32))},
	}, http.StatusCreated)
	if err := h.srv.RunAgentUpgradeCampaignOnce(ctx, h.tenant); err != nil {
		t.Fatal(err)
	}
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"agent.upgrade"}, Limit: 4, LeaseSeconds: 120})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: jobs=%d err=%v", len(claimed.Jobs), err)
	}
	job := claimed.Jobs[0]
	extend := func() bool {
		t.Helper()
		resp, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{
			JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: 120})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Accepted
	}
	if !extend() {
		t.Fatal("a running rollout does not extend its own order")
	}
	post("/api/v1/agents/upgrade-campaign/pause", "pause-stop", nil, http.StatusOK)
	if extend() {
		t.Error("a paused rollout still extends an order without maintenance windows")
	}
	resp, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, "checked 2.0.0; the upgrade guard installs it", ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Accepted || !resp.ReceiptRecorded {
		t.Errorf("report on an order that was taken back: accepted=%v recorded=%v, want only recorded", resp.Accepted, resp.ReceiptRecorded)
	}
}
