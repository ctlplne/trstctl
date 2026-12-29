// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Closed reasons for a claimed job that an agent can no longer finish. They are
// what the job shows as its end; the work may or may not have happened on the host.
const (
	AgentJobEndedAgentLeft  = "agent_left"
	AgentJobEndedByOperator = "ended_by_operator"
)

// EndAgentClaimedJobsTx ends every job that agentID holds and has not reported, so that nothing
// waits for a machine that has left. Such a job is not offered again: its effect may have
// happened, and a person decides what to do about it. keepRenewals leaves host renewals to the
// agent that enrolls again under the same name: it makes a new key and finishes them, and doing
// that twice does no harm. record is called with the number of jobs before any of them ends.
func (s *Store) EndAgentClaimedJobsTx(ctx context.Context, tx pgx.Tx, tenantID, agentID, reason string, keepRenewals bool, at time.Time, record func(jobs int) error) error {
	rows, err := tx.Query(ctx, `SELECT id FROM outbox WHERE tenant_id = $1 AND claimed_by_agent_id = $2::uuid AND claim_completed_at IS NULL
		   AND NOT ($3 AND destination = 'endpoint.renew') ORDER BY id FOR UPDATE`, tenantID, agentID, keepRenewals)
	if err != nil {
		return err
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(held) == 0 {
		return err
	}
	if err := record(len(held)); err != nil {
		return err
	}
	return endHeldJobsTx(ctx, tx, tenantID, held, reason, at)
}

func endHeldJobsTx(ctx context.Context, tx pgx.Tx, tenantID string, held []int64, reason string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE outbox
	    SET claimed_by_agent_id = NULL,
	        claim_expires_at    = NULL,
	        claim_completed_at  = $4,
	        status              = 'failed',
	        attempts            = attempts + 1,
	        last_error          = $3
	  WHERE tenant_id = $1 AND id = ANY($2::bigint[])`, tenantID, held, reason, at.UTC())
	return err
}

// AgentJobHold is one job that an agent holds, as an operator needs to read it.
type AgentJobHold struct {
	Row         int64
	Destination string
	AgentID     string
	AgentName   string
	QueuedAt    time.Time
	LeaseEnds   *time.Time
	// Live is true while the agent is enrolled and within its lease.
	Live bool
}

// HeldAgentJobTx reads and locks one job that agentID holds and has not reported, or returns
// false when it holds no such job. Live says that the agent may still run it and report.
func (s *Store) HeldAgentJobTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string, row int64) (AgentJobHold, bool, error) {
	hold := AgentJobHold{AgentID: agentID}
	err := tx.QueryRow(ctx, `SELECT o.id, o.destination, coalesce(a.name, ''), o.created_at, o.claim_expires_at,
		   (o.claim_expires_at > now() AND coalesce(a.status, '') <> 'offboarded')
		  FROM outbox o LEFT JOIN agents a ON a.tenant_id = o.tenant_id AND a.id = o.claimed_by_agent_id
		 WHERE o.tenant_id = $1 AND o.id = $3 AND o.claimed_by_agent_id = $2::uuid AND o.claim_completed_at IS NULL
		   FOR UPDATE OF o`, tenantID, agentID, row).
		Scan(&hold.Row, &hold.Destination, &hold.AgentName, &hold.QueuedAt, &hold.LeaseEnds, &hold.Live)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentJobHold{}, false, nil
	}
	return hold, err == nil, err
}

// EndHeldAgentJobTx ends the job of HeldAgentJobTx by an operator's decision.
func (s *Store) EndHeldAgentJobTx(ctx context.Context, tx pgx.Tx, tenantID string, hold AgentJobHold, at time.Time) error {
	return endHeldJobsTx(ctx, tx, tenantID, []int64{hold.Row}, AgentJobEndedByOperator, at)
}

// AgentJobHoldingTargetTx finds the claimed job that keeps work on one effect
// lane or identity waiting, with the agent that holds it.
func (s *Store) AgentJobHoldingTargetTx(ctx context.Context, tx pgx.Tx, tenantID, originalID, lane string) (AgentJobHold, bool, error) {
	var hold AgentJobHold
	err := tx.QueryRow(ctx, `SELECT o.id, o.destination, COALESCE(o.claimed_by_agent_id::text, ''), COALESCE(a.name, ''),
		o.created_at, o.claim_expires_at
		FROM outbox o LEFT JOIN agents a ON a.tenant_id = o.tenant_id AND a.id = o.claimed_by_agent_id
		WHERE o.tenant_id = $1 AND o.status IN ('pending', 'processing')
		  AND (o.effect_lane = $3 OR CASE WHEN o.destination IN
		      ('ca.issue', 'ca.renew', 'endpoint.renew', 'connector.deploy', 'connector.rollback')
		      THEN convert_from(o.payload, 'UTF8')::jsonb->>'identity_id' = $2 ELSE false END)
		ORDER BY (o.claimed_by_agent_id IS NOT NULL) DESC, o.created_at LIMIT 1`, tenantID, originalID, lane).
		Scan(&hold.Row, &hold.Destination, &hold.AgentID, &hold.AgentName, &hold.QueuedAt, &hold.LeaseEnds)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentJobHold{}, false, nil
	}
	return hold, err == nil, err
}

// HeldAgentJobListing is one job an agent holds without having reported it, with the name of the
// identity it works for where the job names one.
type HeldAgentJobListing struct {
	AgentHold    AgentJobHold
	IdentityName string
}

// maxHeldJobListing bounds one read: a tenant with more held jobs than this has a bigger
// problem than a long list.
const maxHeldJobListing = 1000

// HeldAgentJobs lists, keyed by agent ID, every job that an agent holds and has not reported,
// whether or not its lease still runs. Live says that the agent may still finish it.
func (s *Store) HeldAgentJobs(ctx context.Context, tenantID string) (map[string][]HeldAgentJobListing, error) {
	out := map[string][]HeldAgentJobListing{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.claimed_by_agent_id::text, o.id, o.destination, coalesce(a.name, ''), o.created_at, o.claim_expires_at,
			   (o.claim_expires_at > now() AND coalesce(a.status, '') <> 'offboarded'), coalesce(i.name, '')
			  FROM outbox o
			  LEFT JOIN agents a ON a.tenant_id = o.tenant_id AND a.id = o.claimed_by_agent_id
			  LEFT JOIN identities i ON i.tenant_id = o.tenant_id AND i.id::text = CASE WHEN o.destination IN
			       ('ca.issue', 'ca.renew', 'endpoint.renew', 'connector.deploy', 'connector.rollback')
			       THEN convert_from(o.payload, 'UTF8')::jsonb->>'identity_id' END
			 WHERE o.tenant_id = $1 AND o.claimed_by_agent_id IS NOT NULL AND o.claim_completed_at IS NULL
			 ORDER BY o.id LIMIT $2`, tenantID, maxHeldJobListing)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var listing HeldAgentJobListing
			hold := &listing.AgentHold
			if err := rows.Scan(&hold.AgentID, &hold.Row, &hold.Destination, &hold.AgentName, &hold.QueuedAt, &hold.LeaseEnds, &hold.Live, &listing.IdentityName); err != nil {
				return err
			}
			out[hold.AgentID] = append(out[hold.AgentID], listing)
		}
		return rows.Err()
	})
	return out, err
}
