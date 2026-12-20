// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// AgentUpgradeCampaignActiveError refuses a second rollout while one is active.
// The API renders it as a 409 problem naming the active campaign.
type AgentUpgradeCampaignActiveError struct {
	ActiveID      string
	TargetVersion string
}

func (e *AgentUpgradeCampaignActiveError) Error() string {
	return fmt.Sprintf("orchestrator: a campaign is already active for this tenant (%s, target %s); finish, halt, or cancel it "+
		"before starting another — two rollouts over one fleet cannot tell each other's agents apart", e.ActiveID, e.TargetVersion)
}

// OpenAgentUpgradeCampaign starts a staged rollout (A5).
//
// artifacts may be empty: that opens an OBSERVE-ONLY campaign, which gates
// rings on the versions the fleet reports while something else moves agents —
// the only mode that existed before dispatch was built. With artifacts, the
// sweep dispatches agent.upgrade jobs ring by ring and the fleet moves itself.
func (o *Orchestrator) OpenAgentUpgradeCampaign(ctx context.Context, tenantID, targetVersion, createdBy string, artifacts []fleet.Artifact, soakSeconds int) (store.AgentUpgradeCampaign, error) {
	if strings.TrimSpace(targetVersion) == "" {
		return store.AgentUpgradeCampaign{}, fmt.Errorf("orchestrator: an upgrade campaign needs a target version")
	}
	if err := fleet.ValidateArtifacts(artifacts); err != nil {
		return store.AgentUpgradeCampaign{}, fmt.Errorf("orchestrator: %w", err)
	}
	if err := fleet.ValidateSoak(soakSeconds); err != nil {
		return store.AgentUpgradeCampaign{}, fmt.Errorf("orchestrator: %w", err)
	}
	id := uuid.NewString()
	payload, err := json.Marshal(projections.AgentUpgradeCampaignOpened{
		ID: id, TargetVersion: strings.TrimSpace(targetVersion), CreatedBy: createdBy,
		Artifacts: artifacts, SoakSeconds: soakSeconds,
	})
	if err != nil {
		return store.AgentUpgradeCampaign{}, err
	}
	// The one-active-campaign rule is checked and the event appended under one
	// tenant-scoped lock, inside the transaction that projects it. A check outside
	// the lock let concurrent opens all pass, all append events, and every loser's
	// projection fail on the active-campaign index after its event was already
	// durable, which wedged the event tail and dropped readiness (DP2-048).
	next := events.Event{Type: projections.EventAgentUpgradeCampaignOpened, TenantID: tenantID, Data: payload}
	var ev events.Event
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockUpgradeCampaign(ctx, tx, tenantID); err != nil {
			return err
		}
		active, found, err := o.store.ActiveAgentUpgradeCampaignTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if found {
			// Two concurrent rollouts to one fleet would each see the other's
			// agents as unexpectedly-versioned. One would halt on the other's work,
			// or worse, would not.
			return &AgentUpgradeCampaignActiveError{ActiveID: active.ID, TargetVersion: active.TargetVersion}
		}
		ev, err = o.log.Append(ctx, next)
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, ev)
	})
	if err != nil {
		return store.AgentUpgradeCampaign{}, err
	}
	encoded, err := fleet.EncodeArtifacts(artifacts)
	if err != nil {
		return store.AgentUpgradeCampaign{}, err
	}
	return store.AgentUpgradeCampaign{
		ID: id, TenantID: tenantID, TargetVersion: targetVersion,
		Status: fleet.StatePending, CreatedBy: createdBy, ArtifactsJSON: encoded, CreatedAt: ev.Time,
	}, nil
}

// ErrAgentUpgradeCampaignChanged asks a caller to load the campaign again.
var ErrAgentUpgradeCampaignChanged = errors.New("the rollout changed after review. Refresh the campaign and review its new state")

// AgentUpgradeReview identifies the operator's snapshot. The reason can change
// during a soak without changing updated_at, and a resume can revisit a ring.
func AgentUpgradeReview(c store.AgentUpgradeCampaign) string {
	return crypto.SHA256Hex([]byte(strings.Join([]string{
		"upgrade-review-v1", c.TenantID, c.ID, c.TargetVersion, c.Status, c.CurrentRing, c.HaltedAtRing, c.DispatchedRing,
		fmt.Sprint(c.DispatchRound), fmt.Sprint(c.SoakSeconds), c.Reason, c.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}, "\x00")))
}

// Share the existing opener lock with the sweep and both operator controls.
// Validate inside the same tenant transaction, before appending the event.
func lockUpgradeCampaign(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"agent-upgrade-campaign-open\x1f"+tenantID); err != nil {
		return fmt.Errorf("orchestrator: lock campaign: %w", err)
	}
	return nil
}

func (o *Orchestrator) checkUpgradeCampaignTx(ctx context.Context, tx pgx.Tx, tenantID string, expected store.AgentUpgradeCampaign) error {
	if err := lockUpgradeCampaign(ctx, tx, tenantID); err != nil {
		return err
	}
	current, found, err := o.store.ActiveAgentUpgradeCampaignTx(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	if !found || AgentUpgradeReview(expected) != AgentUpgradeReview(current) {
		return ErrAgentUpgradeCampaignChanged
	}
	return nil
}

// DispatchAgentUpgradeRing hands every agent in a ring its own agent.upgrade
// job (A5). One event records the round; the outbox rows are enqueued in the
// same transaction the event projects in (AN-6), keyed deterministically by
// (campaign, round, agent) so a replayed event re-derives exactly the same
// rows and a crash between append and enqueue heals without a double dispatch.
func (o *Orchestrator) DispatchAgentUpgradeRing(
	ctx context.Context, tenantID string, c store.AgentUpgradeCampaign,
	ring fleet.Ring, round int, agents []store.Agent, artifacts []fleet.Artifact,
) error {
	if len(agents) == 0 {
		return fmt.Errorf("orchestrator: refusing to dispatch an empty %s ring", ring)
	}
	jobs := make([]projections.UpgradeJobRef, 0, len(agents))
	for _, a := range agents {
		jobs = append(jobs, projections.UpgradeJobRef{
			AgentID: a.ID,
			JobKey:  fmt.Sprintf("agent-upgrade:%s:%d:%s", c.ID, round, a.ID),
		})
	}
	payload, err := json.Marshal(projections.AgentUpgradeRingDispatched{
		CampaignID: c.ID, Ring: string(ring), Round: round,
		TargetVersion: c.TargetVersion, Artifacts: artifacts, Jobs: jobs,
	})
	if err != nil {
		return err
	}
	intent, err := json.Marshal(fleet.UpgradeIntent{
		CampaignID: c.ID, Ring: string(ring), Round: round,
		TargetVersion: c.TargetVersion, Artifacts: artifacts,
	})
	if err != nil {
		return err
	}
	eventID := events.NewID()
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.checkUpgradeCampaignTx(ctx, tx, tenantID, c); err != nil {
			return err
		}
		if !fleet.CanDispatch(c.Status) {
			return ErrAgentUpgradeCampaignChanged
		}
		ev, err := o.log.Append(ctx, events.Event{
			ID: eventID, Type: projections.EventAgentUpgradeRingDispatched,
			TenantID: tenantID, SchemaVersion: 1, Data: payload,
		})
		if err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		for _, j := range jobs {
			// EnqueueIfAbsent, not Enqueue: the deterministic key makes a
			// replay (or the crash-heal path re-running this event) a no-op
			// rather than a second order to the same agent.
			if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
				TenantID:        tenantID,
				Destination:     agentUpgradeDestination,
				IdempotencyKey:  j.JobKey,
				Payload:         intent,
				RequiredAgentID: j.AgentID,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// agentUpgradeDestination is the outbox destination/job kind for agent
// self-upgrades (A5). The dispatcher's claim SQL refuses every row that
// demands a specific agent, so these rows are reachable only through
// ClaimAgentJobs — by exactly the agent each row names.
const agentUpgradeDestination = "agent.upgrade"

var ErrAgentUpgradeRingUnknownAgent = errors.New("orchestrator: agent not found for upgrade ring")

// AdvanceAgentUpgradeCampaign records a campaign state change.
//
// The decision itself is fleet.Advance's; this only persists it. Keeping the
// rule in a pure function and the write here means a second caller cannot
// implement a slightly different halt.
func (o *Orchestrator) AdvanceAgentUpgradeCampaign(ctx context.Context, tenantID string, c store.AgentUpgradeCampaign, d fleet.Decision, haltedAt fleet.Ring) error {
	payload, err := json.Marshal(projections.AgentUpgradeCampaignAdvanced{
		ID: c.ID, Status: d.NextState, CurrentRing: string(d.NextRing),
		HaltedAtRing: string(haltedAt), Reason: d.Reason,
	})
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.checkUpgradeCampaignTx(ctx, tx, tenantID, c); err != nil {
			return err
		}
		event, err := o.log.Append(ctx, events.Event{Type: projections.EventAgentUpgradeCampaignAdvanced, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}

// AssignAgentUpgradeRing places an agent in a rollout ring.
func (o *Orchestrator) AssignAgentUpgradeRing(ctx context.Context, tenantID, agentID, ring string) error {
	if _, err := uuid.Parse(agentID); err != nil {
		return fmt.Errorf("orchestrator: agent ID must be a UUID: %w", err)
	}
	switch fleet.Ring(ring) {
	case fleet.RingCanary, fleet.RingEarly, fleet.RingBroad:
	default:
		if ring != "" {
			return fmt.Errorf("orchestrator: %q is not a rollout ring; use canary, early, broad, or empty to unassign", ring)
		}
	}
	if _, err := o.store.GetAgent(ctx, tenantID, agentID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAgentUpgradeRingUnknownAgent
		}
		return err
	}
	return o.emitAgentUpgradeRing(ctx, tenantID, agentID, ring)
}

// Auto-assignment already loaded its candidate agents in one tenant-scoped
// query; emitting them directly avoids a second full agent read per member.
func (o *Orchestrator) emitAgentUpgradeRing(ctx context.Context, tenantID, agentID, ring string) error {
	payload, err := json.Marshal(projections.AgentUpgradeRingAssigned{AgentID: agentID, Ring: ring})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventAgentUpgradeRingAssigned, tenantID, payload)
	return err
}

// AutoAssignAgentUpgradeRings places every unassigned, in-service agent into a
// rollout ring deterministically (A69): fresh, longest-enrolled agents become
// the canary, the next share the early ring, the rest broad. Agents an operator
// already placed are never moved. Each placement is the same
// agent.upgrade.ring_assigned event a manual assignment emits, so the fleet's
// history reads the same either way.
func (o *Orchestrator) AutoAssignAgentUpgradeRings(ctx context.Context, tenantID string, canaryCount, earlyPercent int) (fleet.AutoAssignment, error) {
	agents, err := o.store.UnassignedUpgradeCandidates(ctx, tenantID)
	if err != nil {
		return fleet.AutoAssignment{}, err
	}
	candidates := make([]fleet.RingCandidate, 0, len(agents))
	for _, a := range agents {
		candidates = append(candidates, fleet.RingCandidate{AgentID: a.ID, Name: a.Name, Version: a.Version, EnrolledAt: a.CreatedAt, LastSeenAt: a.LastSeenAt})
	}
	interval := o.agentHeartbeatInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	plan, err := fleet.PlanAutoRings(candidates, canaryCount, earlyPercent, time.Now().UTC(), 3*interval)
	if err != nil {
		return fleet.AutoAssignment{}, err
	}
	for ring, members := range map[fleet.Ring][]fleet.RingCandidate{fleet.RingCanary: plan.Canary, fleet.RingEarly: plan.Early, fleet.RingBroad: plan.Broad} {
		for _, member := range members {
			if err := o.emitAgentUpgradeRing(ctx, tenantID, member.AgentID, string(ring)); err != nil {
				return fleet.AutoAssignment{}, fmt.Errorf("orchestrator: place %s in %s: %w", member.Name, ring, err)
			}
		}
	}
	return plan, nil
}
