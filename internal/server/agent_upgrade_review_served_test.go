// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/sshtrustrollout"
	"trstctl.com/trstctl/internal/store"
)

func TestServedUpgradeReviewBindsCampaignAndGatesStaleWorkers(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:write", "agents:relay.grant")
	// The exact-name endpoint resolves the certificate-bound identity, so the
	// fake must use the same deterministic ID as real enrollment.
	member := store.Agent{TenantID: h.tenant, ID: sshtrustrollout.EnrolledAgentID(h.tenant, "review-canary"), Name: "review-canary", Status: "active", Version: "1.0.0"}
	if err := h.store.UpsertAgent(t.Context(), member); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/agents/upgrade-campaign"
	request := func(method, url, key string, data any, want int) []byte {
		t.Helper()
		code, body := secretsReqKey(t, h, method, url, tok, key, data)
		if code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, url, code, want, body)
		}
		return body
	}
	verifyRing := func(want string) {
		t.Helper()
		var list struct {
			Agents []struct {
				ID   string  `json:"id"`
				Ring *string `json:"upgrade_ring"`
			} `json:"agents"`
		}
		raw := request(http.MethodGet, "/api/v1/agents?name=review-canary", "", nil, 200)
		if err := json.Unmarshal(raw, &list); err != nil || len(list.Agents) != 1 || list.Agents[0].ID != member.ID || list.Agents[0].Ring == nil || *list.Agents[0].Ring != want {
			t.Fatalf("expected exact member with explicit ring %q: %v", want, err)
		}
	}
	verifyRing("")
	request(http.MethodPost, "/api/v1/agents/upgrade-ring", "assign-review-ring", map[string]any{"agent_id": member.ID, "ring": "canary"}, 200)
	verifyRing("canary")
	request(http.MethodPost, path, "open-review", map[string]any{"target_version": "2.0.0", "soak_seconds": 45}, 201)
	load := func() store.AgentUpgradeCampaign {
		t.Helper()
		c, ok, err := h.store.ActiveAgentUpgradeCampaign(t.Context(), h.tenant)
		if err != nil || !ok {
			t.Fatalf("missing campaign: %v", err)
		}
		return c
	}
	review := func() string {
		t.Helper()
		var out struct {
			Revision string `json:"review_revision"`
			Observe  bool   `json:"observe_only"`
			Soak     int    `json:"soak_seconds"`
		}
		raw := request(http.MethodGet, path, "", nil, 200)
		if err := json.Unmarshal(raw, &out); err != nil || len(out.Revision) != 64 || !out.Observe || out.Soak != 45 {
			t.Fatalf("incomplete reviewed GET: %v", err)
		}
		return out.Revision
	}
	pending := load()
	first := review()
	request(http.MethodPost, path+"/pause?expected_revision=", "empty", nil, 400)
	request(http.MethodPost, path+"/pause?expected_revision="+first+"&expected_revision="+first, "dup", nil, 400)
	request(http.MethodPost, path+"/pause?expected_revision="+strings.Repeat("a", 64), "wrong", nil, 409)
	if load().Status != fleet.StatePending {
		t.Fatal("a stale request changed the rollout")
	}
	pauseURL := path + "/pause?expected_revision=" + first
	receipt := request(http.MethodPost, pauseURL, "pause-reviewed", nil, 200)
	if !strings.Contains(string(receipt), `"observe_only":true`) {
		t.Fatal("pause receipt falsely claims executable dispatch")
	}
	paused := review()
	if paused == first || load().Status != fleet.StatePaused {
		t.Fatal("pause failed to produce a new review")
	}
	request(http.MethodPost, pauseURL, "pause-reviewed", nil, 200)
	request(http.MethodPost, path+"/pause?expected_revision="+paused, "pause-reviewed", nil, 409)
	request(http.MethodPost, path+"/resume?expected_revision="+first, "resume-stale", nil, 409)
	// Simulate a worker which read the pending snapshot before the operator paused it.
	if err := h.srv.orch.AdvanceAgentUpgradeCampaign(t.Context(), h.tenant, pending, fleet.Decision{NextState: fleet.StateRunning, NextRing: fleet.RingEarly}, ""); !errors.Is(err, orchestrator.ErrAgentUpgradeCampaignChanged) {
		t.Fatalf("stale progress: %v", err)
	}
	if err := h.srv.orch.DispatchAgentUpgradeRing(t.Context(), h.tenant, pending, fleet.RingCanary, 1, []store.Agent{member}, nil); !errors.Is(err, orchestrator.ErrAgentUpgradeCampaignChanged) {
		t.Fatalf("stale dispatch: %v", err)
	}
	if current := load(); current.Status != fleet.StatePaused || current.DispatchRound != 0 {
		t.Fatalf("stale worker crossed pause: %s round %d", current.Status, current.DispatchRound)
	}
	if c := load(); c.CurrentRing != "" || c.DispatchedRing != "" {
		t.Fatalf("pre-dispatch pause invented progress: current %q dispatched %q", c.CurrentRing, c.DispatchedRing)
	}
	request(http.MethodPost, path+"/resume", "resume-before-dispatch-unreviewed", nil, 409)
	if review() != paused {
		t.Fatal("unreviewed resume changed the pause")
	}
	request(http.MethodPost, path+"/resume?expected_revision="+paused, "resume-reviewed", nil, 200)
	if c := load(); c.Status != fleet.StateRunning || c.CurrentRing != "canary" {
		t.Fatal("pending pause must resume on canary")
	}
	// A past halt is useful history, not the restart point of a new pause.
	if err := h.srv.orch.AdvanceAgentUpgradeCampaign(t.Context(), h.tenant, load(), fleet.Decision{NextState: fleet.StateHalted, NextRing: fleet.RingCanary}, fleet.RingCanary); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, path+"/pause", "pause-halted", nil, 409)
	request(http.MethodPost, path+"/resume", "legacy-resume", nil, 200)
	older := review()
	if err := h.srv.orch.AdvanceAgentUpgradeCampaign(t.Context(), h.tenant, load(), fleet.Decision{NextState: fleet.StateRunning, NextRing: fleet.RingEarly}, ""); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, path+"/pause?expected_revision="+older, "prior-ring", nil, 409)
	request(http.MethodPost, path+"/pause?expected_revision="+review(), "pause-early", nil, 200)
	request(http.MethodPost, path+"/resume?expected_revision="+review(), "resume-early", nil, 200)
	if c := load(); c.CurrentRing != "early" || c.HaltedAtRing != "canary" {
		t.Fatalf("active ring %q, historical halt %q", c.CurrentRing, c.HaltedAtRing)
	}
}
