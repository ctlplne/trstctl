// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"

	googleuuid "github.com/google/uuid"

	"errors"
	"fmt"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type upgradeCampaignBody struct {
	TargetVersion string `json:"target_version"`
	// Artifacts turns the campaign from observe-only into a rollout that
	// DISPATCHES: one downloadable build per platform, each pinned by its
	// sha256. Omitted = observe-only, the pre-dispatch behavior.
	Artifacts []fleet.Artifact `json:"artifacts,omitempty"`
	// SoakSeconds keeps a verified ring under observation for this long before
	// the next ring is dispatched (A70). Zero, the default, advances at once.
	SoakSeconds int `json:"soak_seconds,omitempty"`
}

type ringAssignBody struct {
	AgentID string `json:"agent_id"`
	Ring    string `json:"ring"`
}

type upgradeCampaignResponse struct {
	ID            string `json:"id,omitempty"`
	TargetVersion string `json:"target_version,omitempty"`
	// Active distinguishes "no campaign has ever run" from "one is running".
	Active bool   `json:"active"`
	Status string `json:"status,omitempty"`
	// CurrentRing and HaltedAtRing are both served: an operator needs to know
	// where a resume would restart, which is the halted ring and not the next.
	CurrentRing  string `json:"current_ring,omitempty"`
	HaltedAtRing string `json:"halted_at_ring,omitempty"`
	// Reason explains a halt. "halted" alone sends somebody to read logs.
	Reason string `json:"reason,omitempty"`
	// Rings and Versions are the fleet's shape. Unassigned is a key in Rings
	// and is never folded into broad.
	Rings    map[string]int `json:"rings"`
	Versions map[string]int `json:"versions"`
	// ObserveOnly says whether this campaign merely gates (no artifacts were
	// published) or dispatches agent.upgrade jobs itself. Served so the
	// console can say which one the operator actually started — a gating
	// campaign that looks like a pushing one reads as a rollout that hangs.
	ObserveOnly bool `json:"observe_only"`
	// DispatchedRing and DispatchRound describe the live dispatch state:
	// which ring currently holds jobs and how many rounds have been sent.
	DispatchedRing string `json:"dispatched_ring,omitempty"`
	DispatchRound  int    `json:"dispatch_round,omitempty"`
	// SoakSeconds is the campaign's per-ring soak window; the reason says when
	// a soaking ring may advance.
	SoakSeconds int `json:"soak_seconds"`
	// FunctionalChecks summarizes the post-upgrade self-checks (A71) of the
	// live dispatch round (or the current ring, observe-only): an agent on the
	// target build is verified only once its check passed.
	FunctionalChecks *store.AgentSelfCheckSummary `json:"functional_checks,omitempty"`
	Guidance         string                       `json:"guidance"`
}

const upgradeGuidance = "A staged rollout halts AUTOMATICALLY when a ring fails: one unhealthy " +
	"agent is enough, and so is silence — an agent that took an upgrade and stopped answering is " +
	"the most likely shape of a bad build, so it is never scored as a success. An agent that came " +
	"back on the target build is verified only once it passed the functional self-check queued " +
	"for it (its exec profile still resolves, its plugins loaded, it claims and signs over the " +
	"channel); a failed check halts the ring too. Resuming restarts " +
	"at the ring that halted, not past it; skipping ahead would leave the agents whose failure " +
	"stopped the rollout on the broken build while the campaign reported success. Pause gates " +
	"dispatch, not just the button. An empty ring halts too: an unassigned canary proves nothing, " +
	"and advancing through it would skip the stage whose failure is supposed to stop the rollout."

func (a *API) getUpgradeCampaign(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out := upgradeCampaignResponse{Guidance: upgradeGuidance,
		Rings: map[string]int{}, Versions: map[string]int{}}
	if rings, err := a.store.AgentRingCounts(r.Context(), tenantID); err == nil {
		out.Rings = rings
	}
	if versions, err := a.store.AgentVersionHistogram(r.Context(), tenantID); err == nil {
		out.Versions = versions
	}
	c, active, err := a.store.ActiveAgentUpgradeCampaign(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if active {
		out.Active = true
		out.ID, out.TargetVersion, out.Status = c.ID, c.TargetVersion, c.Status
		out.CurrentRing, out.HaltedAtRing, out.Reason = c.CurrentRing, c.HaltedAtRing, c.Reason
		out.ObserveOnly = len(c.ArtifactsJSON) == 0
		out.DispatchedRing, out.DispatchRound = c.DispatchedRing, c.DispatchRound
		out.SoakSeconds = c.SoakSeconds
		if prefix := selfCheckPrefixForCampaign(c); prefix != "" {
			if summary, err := a.store.AgentSelfCheckSummaryByPrefix(r.Context(), tenantID, prefix); err == nil {
				out.FunctionalChecks = &summary
			}
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) openUpgradeCampaign(w http.ResponseWriter, r *http.Request) {
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body upgradeCampaignBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := fleet.ValidateArtifacts(body.Artifacts); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		// A68: with a publisher key pinned, the digest pin alone is refused.
		if err := fleet.ValidateArtifactSignatures(body.Artifacts, body.TargetVersion, a.agentUpgradePublisherKey); err != nil {
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		if err := fleet.ValidateSoak(body.SoakSeconds); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		c, err := a.orch.OpenAgentUpgradeCampaign(ctx, tenantID, body.TargetVersion, principalSubject(ctx), body.Artifacts, body.SoakSeconds)
		if err != nil {
			var active *orchestrator.AgentUpgradeCampaignActiveError
			if errors.As(err, &active) {
				return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf("a campaign is already active for this tenant (id %s, target %s); finish, halt, or cancel it before starting another", active.ActiveID, active.TargetVersion))
			}
			return 0, nil, err
		}
		return http.StatusCreated, upgradeCampaignResponse{
			ID: c.ID, TargetVersion: c.TargetVersion, Active: true, Status: c.Status,
			ObserveOnly: len(body.Artifacts) == 0,
			SoakSeconds: body.SoakSeconds,
			Rings:       map[string]int{}, Versions: map[string]int{}, Guidance: upgradeGuidance,
		}, nil
	})
}

// campaignControl handles pause and resume through one constructor, so the
// state rules cannot be enforced on one verb and forgotten on the other.
func (a *API) campaignControl(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idem := r.Header.Get("Idempotency-Key")
		a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
			c, active, err := a.store.ActiveAgentUpgradeCampaign(ctx, tenantID)
			if err != nil {
				return 0, nil, err
			}
			if !active {
				return 0, nil, errStatus(http.StatusNotFound, "no active upgrade campaign")
			}
			var d fleet.Decision
			switch action {
			case "pause":
				d = fleet.Decision{NextState: fleet.StatePaused, NextRing: fleet.Ring(c.CurrentRing),
					Reason: "Paused by " + principalSubject(ctx) + "."}
			case "resume":
				at := fleet.Ring(c.HaltedAtRing)
				if at == "" {
					at = fleet.Ring(c.CurrentRing)
				}
				d, err = fleet.Resume(c.Status, at)
				if err != nil {
					return 0, nil, errStatusFrom(http.StatusConflict, err)
				}
			}
			if err := a.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c.ID, d, ""); err != nil {
				return 0, nil, err
			}
			return http.StatusOK, upgradeCampaignResponse{
				ID: c.ID, TargetVersion: c.TargetVersion, Active: true, Status: d.NextState,
				CurrentRing: string(d.NextRing), HaltedAtRing: c.HaltedAtRing, Reason: d.Reason,
				Rings: map[string]int{}, Versions: map[string]int{}, Guidance: upgradeGuidance,
			}, nil
		})
	}
}

func (a *API) assignAgentRing(w http.ResponseWriter, r *http.Request) {
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body ringAssignBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if _, err := googleuuid.Parse(body.AgentID); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "agent_id must be a UUID")
		}
		if err := a.orch.AssignAgentUpgradeRing(ctx, tenantID, body.AgentID, strings.TrimSpace(body.Ring)); err != nil {
			if errors.Is(err, orchestrator.ErrAgentUpgradeRingUnknownAgent) {
				return 0, nil, errStatus(http.StatusNotFound, "agent not found")
			}
			return 0, nil, err
		}
		return http.StatusOK, map[string]string{"agent_id": body.AgentID, "ring": body.Ring}, nil
	})
}

type ringAutoAssignBody struct {
	// CanaryCount is how many unassigned agents become the canary (default 1).
	CanaryCount int `json:"canary_count,omitempty"`
	// EarlyPercent is the share of the remaining agents placed in the early
	// ring, rounded up so it is never empty (default 10, at most 90).
	EarlyPercent int `json:"early_percent,omitempty"`
}

type ringAutoAssignedAgent struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
}

type ringAutoAssignment struct {
	Canary     []ringAutoAssignedAgent `json:"canary"`
	EarlyCount int                     `json:"early_count"`
	BroadCount int                     `json:"broad_count"`
	Assigned   int                     `json:"assigned"`
	// Rule says, in words, how the canary was chosen, so the operator can
	// disagree with it before starting the campaign.
	Rule string `json:"rule"`
}

const ringAutoAssignRule = "unassigned agents only; agents heartbeating within three intervals first, then longest enrolled, then by name; the first become the canary, the next share early, the rest broad; every ring keeps at least one agent"

// autoAssignAgentRings places every unassigned agent deterministically (A69).
func (a *API) autoAssignAgentRings(w http.ResponseWriter, r *http.Request) {
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body ringAutoAssignBody
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &body); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
		}
		plan, err := a.orch.AutoAssignAgentUpgradeRings(ctx, tenantID, body.CanaryCount, body.EarlyPercent)
		if err != nil {
			if errors.Is(err, fleet.ErrAutoRingsTooFew) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		out := ringAutoAssignment{Canary: make([]ringAutoAssignedAgent, 0, len(plan.Canary)), EarlyCount: len(plan.Early), BroadCount: len(plan.Broad), Rule: ringAutoAssignRule}
		for _, c := range plan.Canary {
			out.Canary = append(out.Canary, ringAutoAssignedAgent{AgentID: c.AgentID, Name: c.Name})
		}
		out.Assigned = len(plan.Canary) + len(plan.Early) + len(plan.Broad)
		return http.StatusOK, out, nil
	})
}

// selfCheckPrefixForCampaign is the outbox-key prefix of the campaign's live
// functional checks (A71): the dispatch round's, or the current ring's for an
// observe-only campaign. It mirrors the keys the sweep derives.
func selfCheckPrefixForCampaign(c store.AgentUpgradeCampaign) string {
	if len(c.ArtifactsJSON) > 0 {
		if c.DispatchedRing == "" {
			return ""
		}
		return fmt.Sprintf("agent-upgrade:%s:%d:", c.ID, c.DispatchRound)
	}
	ring := c.CurrentRing
	if ring == "" {
		ring = string(fleet.Rings[0])
	}
	return fmt.Sprintf("agent-selfcheck:%s:%s:", c.ID, ring)
}
