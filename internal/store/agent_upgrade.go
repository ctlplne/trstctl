// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agentupgrade"
)

// AgentUpgradeCampaign is a staged rollout of an agent version (A5).
type AgentUpgradeCampaign struct {
	ID            string
	TenantID      string
	TargetVersion string
	Status        string
	CurrentRing   string
	// HaltedAtRing is the ring that stopped the rollout. Resume restarts THERE.
	HaltedAtRing string
	Reason       string
	CreatedBy    string
	// ArtifactsJSON is the operator-published per-platform download set, raw
	// from the jsonb column. nil means OBSERVE-ONLY: the campaign gates rings
	// on the versions it sees but dispatches nothing.
	ArtifactsJSON []byte
	// DispatchRound counts ring dispatches; DispatchedRing is the ring the
	// current round went to. The sweep dispatches whenever DispatchedRing
	// disagrees with the current ring, which is what makes dispatch
	// crash-safe: a crash between "ring entered" and "jobs enqueued" heals on
	// the next sweep.
	DispatchRound  int
	DispatchedRing string
	// SoakSeconds is how long a verified ring must stay healthy before the next
	// ring is dispatched (A70). Zero advances at once.
	SoakSeconds int
	// BatchSize is how many machines change at once; zero means the default.
	BatchSize int
	// WindowsJSON holds the maintenance windows, nil for none.
	WindowsJSON []byte
	// Generation is the first dispatch round that counts since a resume.
	Generation int
	// PreviousVersion is what going back returns to.
	PreviousVersion string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

const campaignCols = `id::text, tenant_id::text, target_version, status, current_ring,
	halted_at_ring, reason, created_by, artifacts, coalesce(dispatch_round, 0),
	coalesce(dispatched_ring, ''), created_at, updated_at, coalesce(soak_seconds, 0),
	coalesce(batch_size, 0), windows, coalesce(generation, 1), coalesce(previous_version, '')`

func scanCampaign(row pgx.Row) (AgentUpgradeCampaign, error) {
	var c AgentUpgradeCampaign
	err := row.Scan(&c.ID, &c.TenantID, &c.TargetVersion, &c.Status, &c.CurrentRing,
		&c.HaltedAtRing, &c.Reason, &c.CreatedBy, &c.ArtifactsJSON, &c.DispatchRound,
		&c.DispatchedRing, &c.CreatedAt, &c.UpdatedAt, &c.SoakSeconds,
		&c.BatchSize, &c.WindowsJSON, &c.Generation, &c.PreviousVersion)
	return c, err
}

// ActiveAgentUpgradeCampaign returns the tenant's live campaign, if any.
func (s *Store) ActiveAgentUpgradeCampaign(ctx context.Context, tenantID string) (AgentUpgradeCampaign, bool, error) {
	var out AgentUpgradeCampaign
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, found, err = s.ActiveAgentUpgradeCampaignTx(ctx, tx, tenantID)
		return err
	})
	return out, found, err
}

// ActiveAgentUpgradeCampaignTx is ActiveAgentUpgradeCampaign inside the caller's
// tenant transaction, so a command can check the one-active-campaign rule and
// append its event under one lock (DP2-048).
func (s *Store) ActiveAgentUpgradeCampaignTx(ctx context.Context, tx pgx.Tx, tenantID string) (AgentUpgradeCampaign, bool, error) {
	c, err := scanCampaign(tx.QueryRow(ctx,
		`SELECT `+campaignCols+` FROM agent_upgrade_campaigns
		  WHERE tenant_id = $1 AND status IN ('pending','running','halted','paused')
		  ORDER BY created_at DESC LIMIT 1`, tenantID))
	if err != nil {
		if pgx.ErrNoRows.Error() == err.Error() {
			return AgentUpgradeCampaign{}, false, nil
		}
		return AgentUpgradeCampaign{}, false, err
	}
	return c, true, nil
}

// AgentRingCounts reports how many agents sit in each ring, and how many are
// UNASSIGNED.
//
// Unassigned is counted separately and never folded into broad: an agent nobody
// deliberately placed must not join the largest ring by default, and an operator
// needs to see that the fleet is not fully triaged before starting a rollout.
func (s *Store) AgentRingCounts(ctx context.Context, tenantID string) (map[string]int, error) {
	out := map[string]int{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT coalesce(nullif(upgrade_ring, ''), 'unassigned'), count(*)
			   FROM agents WHERE tenant_id = $1 GROUP BY 1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ring string
			var n int
			if err := rows.Scan(&ring, &n); err != nil {
				return err
			}
			out[ring] = n
		}
		return rows.Err()
	})
	return out, err
}

// AgentVersionHistogram reports how many agents run each version.
//
// The fleet's version spread is what tells an operator whether a rollout
// actually landed. A campaign that reports "complete" while the histogram still
// shows the old version is the disagreement worth surfacing.
func (s *Store) AgentVersionHistogram(ctx context.Context, tenantID string) (map[string]int, error) {
	out := map[string]int{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT coalesce(nullif(version, ''), 'unknown'), count(*)
			   FROM agents WHERE tenant_id = $1 GROUP BY 1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			var n int
			if err := rows.Scan(&v, &n); err != nil {
				return err
			}
			out[v] = n
		}
		return rows.Err()
	})
	return out, err
}

// AgentsInRing lists the agents a ring would dispatch to.
//
// last_seen_at is scanned because the sweep's grace logic reads it. It was not,
// originally, which made the "seen recently, still mid-upgrade" branch dead
// code: every LastSeenAt came back nil, so a live heartbeating fleet was scored
// silent on the first sweep and every observe-mode campaign halted instantly.
func (s *Store) AgentsInRing(ctx context.Context, tenantID, ring string) ([]Agent, error) {
	var out []Agent
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, name, coalesce(version, ''), last_seen_at FROM agents
			  WHERE tenant_id = $1 AND coalesce(upgrade_ring, '') = $2 ORDER BY id`, tenantID, ring)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Agent
			if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.LastSeenAt); err != nil {
				return err
			}
			a.TenantID = tenantID
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// UnassignedUpgradeCandidates lists the tenant's agents with no rollout ring
// that are still in service (A69): identity, version, enrollment time and
// last heartbeat, which is all the automatic placement needs. Offboarded
// agents are never candidates; an operator's explicit assignment is never
// revisited here.
func (s *Store) UnassignedUpgradeCandidates(ctx context.Context, tenantID string) ([]Agent, error) {
	var out []Agent
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, name, coalesce(version, ''), status, created_at, last_seen_at FROM agents
			  WHERE tenant_id = $1 AND coalesce(upgrade_ring, '') = ''
			    AND offboarded_at IS NULL AND lower(status) <> 'offboarded'
			  ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Agent
			if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.Status, &a.CreatedAt, &a.LastSeenAt); err != nil {
				return err
			}
			a.TenantID = tenantID
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// AgentSelfCheckStatus is one post-upgrade functional check (A71) as the sweep
// reads it: when it was queued and the outcome of its newest signature-verified
// receipt ('executed', 'failed', or ” while unanswered).
type AgentSelfCheckStatus struct {
	DispatchedAt time.Time
	Outcome      string
}

// AgentSelfCheckStatus reads the self-check queued under the given outbox key.
// Rejected receipts are excluded on purpose: a claim whose signature did not
// check out is not evidence of anything.
func (s *Store) AgentSelfCheckStatus(ctx context.Context, tenantID, key string) (AgentSelfCheckStatus, bool, error) {
	var out AgentSelfCheckStatus
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT o.created_at, coalesce(r.outcome, '')
			   FROM outbox o
			   LEFT JOIN LATERAL (
			        SELECT outcome FROM agent_job_receipts r
			         WHERE r.tenant_id = o.tenant_id AND r.job_id = o.id AND r.state = 'verified'
			         ORDER BY r.attempt DESC, r.observed_at DESC
			         LIMIT 1
			   ) r ON true
			  WHERE o.tenant_id = $1 AND o.destination = $2 AND o.idempotency_key = $3`,
			tenantID, AgentSelfCheckDestination, key).Scan(&out.DispatchedAt, &out.Outcome)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return out, found, err
}

// AgentSelfCheckDestination is the outbox destination of the post-upgrade
// functional check (A71); the relay package names the same kind.
const AgentSelfCheckDestination = "agent.self_check"

// AgentSelfCheckSummary counts the functional checks queued under keys with
// the given prefix: still unanswered, passed, failed.
type AgentSelfCheckSummary struct {
	Pending int `json:"pending"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
}

// AgentSelfCheckSummaryByPrefix summarizes one campaign round's (or ring's)
// functional checks for the campaign view.
func (s *Store) AgentSelfCheckSummaryByPrefix(ctx context.Context, tenantID, prefix string) (AgentSelfCheckSummary, error) {
	var out AgentSelfCheckSummary
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*) FILTER (WHERE coalesce(r.outcome, '') = ''),
			        count(*) FILTER (WHERE r.outcome = 'executed'),
			        count(*) FILTER (WHERE r.outcome = 'failed')
			   FROM outbox o
			   LEFT JOIN LATERAL (
			        SELECT outcome FROM agent_job_receipts r
			         WHERE r.tenant_id = o.tenant_id AND r.job_id = o.id AND r.state = 'verified'
			         ORDER BY r.attempt DESC, r.observed_at DESC
			         LIMIT 1
			   ) r ON true
			  WHERE o.tenant_id = $1 AND o.destination = $2 AND o.idempotency_key LIKE $3`,
			tenantID, AgentSelfCheckDestination, prefix+"%").Scan(&out.Pending, &out.Passed, &out.Failed)
	})
	return out, err
}

// LatestAgentUpgradeCampaignTx is LatestAgentUpgradeCampaign inside the
// caller's tenant transaction.
func (s *Store) LatestAgentUpgradeCampaignTx(ctx context.Context, tx pgx.Tx, tenantID string) (AgentUpgradeCampaign, bool, error) {
	c, err := scanCampaign(tx.QueryRow(ctx,
		`SELECT `+campaignCols+` FROM agent_upgrade_campaigns
		  WHERE tenant_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1`, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentUpgradeCampaign{}, false, nil
	}
	return c, err == nil, err
}

// LatestAgentUpgradeCampaign returns the newest campaign whatever its state: a
// finished one still orders the machines that were switched off when it ran.
func (s *Store) LatestAgentUpgradeCampaign(ctx context.Context, tenantID string) (AgentUpgradeCampaign, bool, error) {
	var out AgentUpgradeCampaign
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, found, err = s.LatestAgentUpgradeCampaignTx(ctx, tx, tenantID)
		return err
	})
	return out, found, err
}

// UpgradeMachine is one in-service agent as a rollout sees it: its ring and
// release, its latest order of the campaign and what it reported.
type UpgradeMachine struct {
	ID, Name, Ring, Version string
	LastSeen                *time.Time
	// Report is the agent's upgrade self-report, nil from an older agent.
	Report []byte
	// Round is zero when the campaign never ordered this machine.
	Round          int
	DispatchedAt   time.Time
	JobKey         string
	Claimed        bool
	ReceiptOutcome string
	// Working: the machine holds the order's claim now. HandedOverAt is when
	// it answered the order.
	Working      bool
	HandedOverAt *time.Time
	// CheckQueuedAt and CheckOutcome are the machine's self-check.
	CheckQueuedAt *time.Time
	CheckOutcome  string
}

// AgentUpgradeMachines reads every in-service agent that has a ring, with its
// newest order of the campaign.
func (s *Store) AgentUpgradeMachines(ctx context.Context, tenantID, campaignID string) ([]UpgradeMachine, error) {
	var out []UpgradeMachine
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`WITH latest AS (
			    SELECT DISTINCT ON (agent_id) agent_id, round, dispatched_at, job_key
			      FROM agent_upgrade_dispatches
			     WHERE tenant_id = $1 AND campaign_id = $2
			     ORDER BY agent_id, round DESC
			 ), orders AS (
			    SELECT l.agent_id, l.round, l.dispatched_at, l.job_key,
			           coalesce(o.claim_attempts, 0) > 0 AS claimed, o.id AS job_id,
			           o.claim_completed_at IS NULL AND coalesce(o.claim_expires_at > $4, false) AS working,
			           o.claim_completed_at AS handed_over_at
			      FROM latest l
			      LEFT JOIN outbox o
			        ON o.tenant_id = $1 AND o.idempotency_key = l.job_key AND o.destination = 'agent.upgrade'
			 ), receipts AS (
			    SELECT DISTINCT ON (r.job_id) r.job_id, r.outcome
			      FROM agent_job_receipts r
			     WHERE r.tenant_id = $1 AND r.state = 'verified'
			       AND r.job_id = ANY(ARRAY(SELECT job_id FROM orders))
			     ORDER BY r.job_id, r.attempt DESC, r.observed_at DESC
			 ), checks AS (
			    SELECT o.idempotency_key, o.id, o.created_at
			      FROM outbox o
			     WHERE o.tenant_id = $1 AND o.destination = $3
			 ), check_receipts AS (
			    SELECT DISTINCT ON (r.job_id) r.job_id, r.outcome
			      FROM agent_job_receipts r
			     WHERE r.tenant_id = $1 AND r.state = 'verified'
			       AND r.job_id = ANY(ARRAY(SELECT id FROM checks))
			     ORDER BY r.job_id, r.attempt DESC, r.observed_at DESC
			 )
			 SELECT a.id::text, a.name, a.upgrade_ring, coalesce(a.version, ''), a.last_seen_at, a.upgrade_report,
			        coalesce(d.round, 0), coalesce(d.dispatched_at, 'epoch'), coalesce(d.job_key, ''),
			        coalesce(d.claimed, false), coalesce(r.outcome, ''), c.created_at, coalesce(cr.outcome, ''),
			        coalesce(d.working, false), d.handed_over_at
			   FROM agents a
			   LEFT JOIN orders d ON d.agent_id = a.id
			   LEFT JOIN receipts r ON r.job_id = d.job_id
			   LEFT JOIN checks c ON c.idempotency_key = CASE WHEN d.job_key IS NOT NULL THEN d.job_key || ':selfcheck'
			        ELSE 'agent-selfcheck:' || $2 || ':' || a.upgrade_ring || ':' || a.id::text END
			   LEFT JOIN check_receipts cr ON cr.job_id = c.id
			  WHERE a.tenant_id = $1 AND coalesce(a.upgrade_ring, '') <> ''
			    AND a.offboarded_at IS NULL AND lower(a.status) <> 'offboarded'
			  ORDER BY a.upgrade_ring, a.id`,
			tenantID, campaignID, AgentSelfCheckDestination, time.Now().UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m UpgradeMachine
			if err := rows.Scan(&m.ID, &m.Name, &m.Ring, &m.Version, &m.LastSeen, &m.Report, &m.Round,
				&m.DispatchedAt, &m.JobKey, &m.Claimed, &m.ReceiptOutcome,
				&m.CheckQueuedAt, &m.CheckOutcome, &m.Working, &m.HandedOverAt); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// AgentUpgradeArtifactsFor returns the builds that the newest campaign of one
// target release published, for going back to it.
func (s *Store) AgentUpgradeArtifactsFor(ctx context.Context, tenantID, version string) ([]agentupgrade.Artifact, error) {
	var raw []byte
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT artifacts FROM agent_upgrade_campaigns
			  WHERE tenant_id = $1 AND target_version = $2 AND artifacts IS NOT NULL
			  ORDER BY created_at DESC LIMIT 1`, tenantID, version).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return agentupgrade.DecodeArtifacts(raw)
}

// AgentUpgradeReport reads what an agent last said about its upgrades.
func (s *Store) AgentUpgradeReport(ctx context.Context, tenantID, agentID string) ([]byte, error) {
	var out []byte
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT upgrade_report FROM agents WHERE tenant_id = $1 AND id = $2`, tenantID, agentID).Scan(&out)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return out, err
}
