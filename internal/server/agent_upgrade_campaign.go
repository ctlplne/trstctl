// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// campaignSweepInterval bounds how quickly a ring's result is noticed.
	campaignSweepInterval = time.Minute
	// campaignVerifyGrace is how long a dispatched agent gets to come back on
	// the target version before silence counts against it. Shorter than this
	// and a slow box halts a good rollout; longer and a broken build sits
	// undetected.
	campaignVerifyGrace = fleet.VerifyGrace
	// upgradeReceiptFailed is the outcome field of a signature-verified receipt
	// reporting the upgrade failed (the agent_job_receipts vocabulary, epic A1).
	upgradeReceiptFailed = "failed"
)

// RunAgentUpgradeCampaignOnce advances the tenant's campaign by one step.
//
// Two modes, decided by whether the campaign published artifacts:
//
//   - DISPATCHING (artifacts present): the sweep orders the machines of the
//     ring in batches, inside the maintenance windows, and scores them by what
//     happened to each (fleet.Classify). A failure, a rollback by the machine's
//     own guard, or silence after it took the update halts. A machine that was
//     switched off is counted apart and ordered when it returns, also after the
//     rollout has finished.
//   - OBSERVE-ONLY (no artifacts): for fleets an external mechanism upgrades.
//     Verification is "the agent reports the target version"; an agent seen
//     recently on the old version is treated as mid-upgrade and waited for.
//
// In both modes the REFUSALS live in fleet.Advance; this function only
// assembles the ring's outcome and persists the decision.
func (s *Server) RunAgentUpgradeCampaignOnce(ctx context.Context, tenantID string) error {
	c, found, err := s.store.LatestAgentUpgradeCampaign(ctx, tenantID)
	if err != nil || !found {
		return err
	}
	finished := c.Status == fleet.StateComplete && len(c.ArtifactsJSON) > 0
	if !fleet.CanDispatch(c.Status) && !finished {
		// Halted, paused or cancelled. Returning here is what makes the
		// console's pause real.
		return nil
	}
	ring := fleet.Ring(c.CurrentRing)
	if ring == "" {
		ring = fleet.Rings[0]
	}
	if finished {
		// Every ring is behind a finished rollout: a straggler of any of them
		// is ordered when it returns.
		ring = fleet.Rings[len(fleet.Rings)-1]
	}
	artifacts, err := fleet.DecodeArtifacts(c.ArtifactsJSON)
	if err != nil {
		return fmt.Errorf("server: campaign %s carries undecodable artifacts: %w", c.ID, err)
	}
	if len(artifacts) > 0 {
		return s.stepDispatchingCampaign(ctx, tenantID, c, ring, artifacts)
	}
	agents, err := s.store.AgentsInRing(ctx, tenantID, string(ring))
	if err != nil {
		return err
	}
	if len(agents) == 0 {
		// An empty ring is not a verified ring. Advancing through it would let
		// a rollout skip its canary entirely whenever nobody assigned one —
		// which is exactly the fleet where a canary matters most.
		d := fleet.Decision{
			NextState: fleet.StateHalted,
			Reason: "Halted: the " + string(ring) + " ring has no agents assigned. An empty ring " +
				"proves nothing, and advancing through it would skip the stage whose failure is " +
				"supposed to stop this rollout.",
		}
		return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c, d, ring)
	}
	return s.stepObserveOnlyCampaign(ctx, tenantID, c, ring, agents)
}

// campaignRound is the dispatch round in force: a resumed halt starts a new
// one, so that the orders and receipts of the old one stop counting.
func campaignRound(c store.AgentUpgradeCampaign) int {
	return max(c.Generation, c.DispatchRound, 1)
}

func (s *Server) upgradeGrace() time.Duration {
	if s.upgradeVerifyGrace > 0 {
		return s.upgradeVerifyGrace
	}
	return campaignVerifyGrace
}

// stepDispatchingCampaign is one sweep step for a campaign that owns its
// rollout.
func (s *Server) stepDispatchingCampaign(
	ctx context.Context, tenantID string, c store.AgentUpgradeCampaign,
	ring fleet.Ring, artifacts []fleet.Artifact,
) error {
	rows, err := s.store.AgentUpgradeMachines(ctx, tenantID, c.ID)
	if err != nil {
		return err
	}
	cutoff := time.Now().UTC().Add(-s.upgradeGrace())
	machines := orchestrator.UpgradeMachines(c, rows, cutoff)
	current := slices.Index(fleet.Rings, ring)
	standings := make([]fleet.Standing, 0, len(machines))
	var latest time.Time
	for i, m := range machines {
		if m.Version == c.TargetVersion && !m.Reorder && m.Check == fleet.CheckPending &&
			(m.Dispatched || m.LastSeen == nil || !m.LastSeen.Before(cutoff)) && slices.Index(fleet.Rings, m.Ring) <= current {
			// A71: running the release and answering is not yet working.
			key := selfCheckKeyForRing(c.ID, m.Ring, m.ID)
			if m.Dispatched {
				key = selfCheckKeyForDispatch(rows[i].JobKey)
			}
			state, err := s.functionalCheck(ctx, tenantID, c, m.Ring, m.ID, key, cutoff)
			if err != nil {
				return err
			}
			m.Check = map[functionalCheckState]fleet.CheckState{checkPending: fleet.CheckPending,
				checkPassed: fleet.CheckPassed, checkFailed: fleet.CheckFailed, checkSilent: fleet.CheckSilent}[state]
		}
		if m.Dispatched && m.Ring == ring && m.DispatchedAt.After(latest) {
			latest = m.DispatchedAt
		}
		standing := fleet.Classify(m, c.TargetVersion, cutoff)
		// A278: a pooled gateway draining its live sessions is waiting, not
		// held back.
		if standing.State == fleet.MachineHeld && m.Dispatched && s.pam != nil && s.pam.withholdGatewayUpgrade(ctx, tenantID, m.ID) {
			standing.State, standing.Reason = fleet.MachineUpgrading, ""
		}
		standings = append(standings, standing)
	}
	windows, err := campaignWindows(c)
	if err != nil {
		return err
	}
	plan := fleet.Decide(ring, standings, c.BatchSize, fleet.WindowOpen(windows, time.Now()))
	failed := plan.Outcome.Failed > 0 || plan.Outcome.CheckFailed > 0 || plan.Outcome.Silent() > 0
	if !failed && len(plan.Dispatch) > 0 {
		agents := make([]store.Agent, 0, len(plan.Dispatch))
		for _, id := range plan.Dispatch {
			agents = append(agents, store.Agent{ID: id, TenantID: tenantID})
		}
		s.logger.Info("dispatching agent upgrades",
			slog.String("tenant_id", tenantID), slog.String("campaign_id", c.ID),
			slog.String("ring", string(ring)), slog.Int("agents", len(agents)))
		return s.orch.DispatchAgentUpgradeRing(ctx, tenantID, c, ring, campaignRound(c), agents, artifacts)
	}
	if !failed {
		if c.Status == fleet.StateComplete {
			return nil
		}
		if plan.Blocked != "" {
			return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c,
				fleet.Decision{NextState: fleet.StateHalted, Reason: plan.Blocked}, ring)
		}
		if plan.Wait != "" {
			// Only reasons that stay the same are recorded; counts are in the view.
			if strings.HasPrefix(plan.Wait, "Waiting for the next maintenance") || strings.HasPrefix(plan.Wait, "Every machine left") {
				return s.recordWait(ctx, tenantID, c, ring, plan.Wait)
			}
			return nil
		}
		// A70: before the next ring, the soak window must pass with the ring
		// still healthy. A machine that stops heartbeating during the soak is
		// silence, and silence halts.
		for _, st := range standings {
			if st.Ring == ring && st.State == fleet.MachineUpgraded && c.SoakSeconds > 0 &&
				(st.LastSeen == nil || st.LastSeen.Before(cutoff)) {
				plan.Outcome.Verified--
			}
		}
		if plan.Outcome.Silent() == 0 {
			since := latest
			if since.IsZero() {
				since = c.UpdatedAt
			}
			if until, soaking := fleet.SoakPending(c.SoakSeconds, since, time.Now().UTC()); soaking {
				return s.recordSoak(ctx, tenantID, c, ring, until)
			}
		}
	}
	status := c.Status
	if status == fleet.StateComplete {
		status = fleet.StateRunning
	}
	d := fleet.Advance(status, plan.Outcome)
	haltedAt := fleet.Ring("")
	switch {
	case d.NextState == fleet.StateHalted:
		haltedAt = ring
	case d.NextState == c.Status && d.NextRing == ring:
		return nil
	case d.NextState == fleet.StateComplete && plan.Apart > 0:
		d.Reason = fmt.Sprintf("Every ring verified. %d machines are switched off or held back; they are ordered when they can upgrade.", plan.Apart)
	}
	s.logger.Info("agent upgrade campaign advanced",
		slog.String("tenant_id", tenantID), slog.String("campaign_id", c.ID),
		slog.String("status", d.NextState), slog.String("reason", d.Reason))
	return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c, d, haltedAt)
}

func campaignWindows(c store.AgentUpgradeCampaign) ([]fleet.Window, error) {
	var windows []fleet.Window
	if len(c.WindowsJSON) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(c.WindowsJSON, &windows); err != nil {
		return nil, fmt.Errorf("server: campaign %s carries undecodable maintenance windows: %w", c.ID, err)
	}
	return windows, nil
}

// withholdUpgradeOutsideWindow keeps a queued order queued while its campaign's
// maintenance windows are closed, also for a machine that only now returns.
func (a *agentService) withholdUpgradeOutsideWindow(ctx context.Context, tenantID string, kinds []string) ([]string, error) {
	if !slices.Contains(kinds, agentJobKindUpgrade) {
		return kinds, nil
	}
	c, found, err := a.store.LatestAgentUpgradeCampaign(ctx, tenantID)
	if err != nil || !found {
		return kinds, err
	}
	windows, err := campaignWindows(c)
	if err != nil || fleet.WindowOpen(windows, time.Now()) {
		return kinds, err
	}
	return slices.DeleteFunc(slices.Clone(kinds), func(kind string) bool { return kind == agentJobKindUpgrade }), nil
}

// stepObserveOnlyCampaign scores a ring for a campaign with no artifacts: the
// pre-dispatch mode, where something else moves agents onto the version and
// this loop only gates.
//
// Verification is "the agent came back and reported the target version, has
// been seen since, and passed the functional self-check queued for it" (A71).
// The version report is a genuine post-upgrade health signal — an agent that
// took a bad build and cannot start never reports it — and the self-check is
// what makes verified mean the agent still does its work.
func (s *Server) stepObserveOnlyCampaign(
	ctx context.Context, tenantID string, c store.AgentUpgradeCampaign,
	ring fleet.Ring, agents []store.Agent,
) error {
	outcome := fleet.RingOutcome{Ring: ring, Dispatched: len(agents)}
	cutoff := time.Now().UTC().Add(-campaignVerifyGrace)
	waiting := false
	for _, a := range agents {
		switch {
		case a.Version == c.TargetVersion:
			state, err := s.functionalCheck(ctx, tenantID, c, ring, a.ID, selfCheckKeyForRing(c.ID, ring, a.ID), cutoff)
			if err != nil {
				return err
			}
			switch state {
			case checkPassed:
				outcome.Verified++
			case checkFailed:
				outcome.CheckFailed++
			case checkPending:
				waiting = true
			}
		case a.LastSeenAt != nil && a.LastSeenAt.After(cutoff):
			// Seen recently but still on the old version: it is mid-upgrade,
			// not failed. Counting it against the ring now would halt every
			// rollout on its own dispatch latency.
			waiting = true
		}
	}
	if waiting && outcome.CheckFailed == 0 {
		return nil
	}
	if outcome.Failed == 0 && outcome.CheckFailed == 0 && outcome.Silent() == 0 {
		// A70, observe-only: the soak clock starts when the campaign entered
		// this ring (its last state change); an agent not seen within the grace
		// during the soak is silence.
		for _, a := range agents {
			if a.LastSeenAt == nil || a.LastSeenAt.Before(cutoff) {
				outcome.Verified--
			}
		}
		if outcome.Silent() == 0 {
			if until, soaking := fleet.SoakPending(c.SoakSeconds, c.UpdatedAt, time.Now().UTC()); soaking {
				return s.recordSoak(ctx, tenantID, c, ring, until)
			}
		}
	}
	d := fleet.Advance(c.Status, outcome)
	haltedAt := fleet.Ring("")
	if d.NextState == fleet.StateHalted {
		haltedAt = ring
	}
	if d.NextState == c.Status && d.NextRing == ring {
		return nil
	}
	s.logger.Info("agent upgrade campaign advanced",
		slog.String("tenant_id", tenantID), slog.String("campaign_id", c.ID),
		slog.String("status", d.NextState), slog.String("reason", d.Reason))
	return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c, d, haltedAt)
}

// RunAgentUpgradeCampaigns is the leader-only ticker.
func (s *Server) RunAgentUpgradeCampaigns(ctx context.Context) {
	if s.store == nil || s.orch == nil {
		return
	}
	sweep := func() {
		tenants, err := s.store.ListTenants(ctx)
		if err != nil {
			s.logger.Warn("upgrade campaign sweep: list tenants failed", slog.String("error", err.Error()))
			return
		}
		for _, t := range tenants {
			if err := s.RunAgentUpgradeCampaignOnce(ctx, t.TenantID); err != nil {
				s.logger.Warn("upgrade campaign sweep failed",
					slog.String("tenant_id", t.TenantID), slog.String("error", err.Error()))
			}
		}
	}
	sweep()
	tk := time.NewTicker(campaignSweepInterval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			sweep()
		}
	}
}

// recordSoak serves the soak as the campaign's reason exactly once per ring:
// the operator reads when the ring may advance instead of a running campaign
// that appears stuck. Later sweeps inside the window change nothing.
//
// The decision keeps the ring, so the projection records it as the same ring
// entry (ApplyAgentUpgradeCampaignAdvancedTx): the window keeps its start, and
// a dispatched ring keeps its round instead of being dispatched again.
func (s *Server) recordSoak(ctx context.Context, tenantID string, c store.AgentUpgradeCampaign, ring fleet.Ring, until time.Time) error {
	reason := fleet.SoakReason(ring, until)
	if c.Reason == reason {
		return nil
	}
	s.logger.Info("agent upgrade ring soaking",
		slog.String("tenant_id", tenantID), slog.String("campaign_id", c.ID),
		slog.String("ring", string(ring)), slog.String("until", until.UTC().Format(time.RFC3339)))
	return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c,
		fleet.Decision{NextState: fleet.StateRunning, NextRing: ring, Reason: reason}, "")
}

// recordWait serves a stable reason why a running rollout does not move.
func (s *Server) recordWait(ctx context.Context, tenantID string, c store.AgentUpgradeCampaign, ring fleet.Ring, reason string) error {
	if c.Reason == reason {
		return nil
	}
	return s.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c,
		fleet.Decision{NextState: c.Status, NextRing: ring, Reason: reason}, "")
}

// recordUpgradeReport keeps what an agent says about its own upgrades. It is
// short printable text, and it can only hold a rollout back, never push it on.
func (a *agentService) recordUpgradeReport(ctx context.Context, info mtls.PeerCertInfo, report *transport.UpgradeReport) error {
	texts := []string{report.Reason}
	if report.Last != nil {
		texts = append(texts, report.Last.Status, report.Last.CampaignID, report.Last.Version, report.Last.Reason)
	}
	for _, text := range texts {
		if text != "" && !validAgentHeartbeatText(text, 512) {
			return status.Error(codes.InvalidArgument, "the upgrade report must be bounded printable UTF-8")
		}
	}
	if a.orch == nil {
		return nil
	}
	if err := a.orch.RecordAgentUpgradeReport(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), *report); err != nil {
		return status.Error(codes.Unavailable, "the upgrade report could not be recorded; retry the heartbeat")
	}
	return nil
}
