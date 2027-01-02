// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/discovery/adcs"
)

// The agent job ledger (epic A1).
//
// Work that touches a customer's estate is decided here and executed there. The
// control plane has no route into a host — that is the whole topology — so the
// agent comes and takes the work over the connection it opened.
//
// The ledger underneath is the outbox, unchanged: an entry is committed in the
// same transaction as the state change that caused it (AN-6), carries an
// idempotency key (AN-5), and is at-least-once. What changes is the consumer.
//
// A claim is a lease. An agent that dies mid-job stops extending it and the entry
// returns to the queue instead of being stuck to a machine that is gone. Claiming
// uses SKIP LOCKED, so two agents polling at the same instant take different
// work rather than blocking on each other or both taking the same job. Every
// query here is tenant-scoped under RLS (AN-1); the one cross-tenant call is the
// leader's lease sweep and is marked as such.

// ADCSForestReadKeyPrefix distinguishes jobs issued by the explicit-read
// protocol. A backup can restore a legacy job (including a live lease) after
// the migration that recalled it. Reject those jobs at every handoff.
const ADCSForestReadKeyPrefix = "adcs-forest-read-v2:"

// holdForestReadTx checks one page against its tenant's live projection.
// A matching key format alone does not authorize an outbox snapshot restored
// after a stop. Lock the outbox row through handoff, so a concurrent recall
// either happens first or sees the lease it must withdraw. Never lock the
// forest here: its writer takes the forest lock before recalling outbox rows.
func holdForestReadTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64, destination, key string) (bool, error) {
	if destination != "adcs.forest_read" {
		return true, nil
	}
	if !strings.HasPrefix(key, ADCSForestReadKeyPrefix) {
		return false, nil
	}
	// Serialize a source change with the handoff. Removal preserves the
	// source for retained findings, but ends its read authority.
	var payload, config []byte
	var forestID, sourceID, readID, relayID string
	var configs []string
	var page int
	err := tx.QueryRow(ctx, `SELECT o.payload, d.config, f.forest_id::text, f.source_id::text,
            f.read_id::text, f.relay_agent_id::text, f.ca_configs, f.read_page
        FROM outbox o JOIN adcs_forests f
        ON f.tenant_id = $1 AND f.relay_agent_id = o.required_agent_id
        JOIN discovery_sources d
          ON d.tenant_id = $1 AND d.id = f.source_id AND d.kind='adcs' AND d.deleted_at IS NULL
        WHERE o.tenant_id = $1 AND o.id = $2 AND o.idempotency_key = $3
          AND o.claimed_by_agent_id = o.required_agent_id AND o.status = 'pending'
          AND o.agent_recalled_at IS NULL AND o.claim_completed_at IS NULL
          AND f.removed_at IS NULL AND (f.read_mode = 'manual' OR (f.read_mode = 'scheduled' AND f.schedule_enabled))
          AND o.idempotency_key = $4 || f.read_id::text || ':' || f.read_page::text
        FOR UPDATE OF o FOR SHARE OF d`, tenantID, jobID, key, ADCSForestReadKeyPrefix).
		Scan(&payload, &config, &forestID, &sourceID, &readID, &relayID, &configs, &page)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var intent adcs.ForestReadIntent
	return json.Unmarshal(payload, &intent) == nil && intent.ForestID == forestID && intent.SourceID == sourceID &&
		intent.ReadID == readID && intent.Page == page && intent.RequiredAgentID == relayID &&
		slices.Equal(intent.CAConfigs, configs) && intent.MatchesSource(config), nil
}

// AgentJob is one claimable unit of estate-touching work.
type AgentJob struct {
	ID             int64
	TenantID       string
	Destination    string
	Payload        []byte
	IdempotencyKey string
	Attempts       int
	ClaimAttempts  int
	ClaimExpiresAt time.Time
	CreatedAt      time.Time
}

// AgentJobResultClaim is the server-authoritative binding for one reported
// result. Destination and key come from the durable job, not agent input.
type AgentJobResultClaim struct {
	QueuedAt       time.Time
	Destination    string
	IdempotencyKey string
	Payload        []byte
}

// HostDeployEvidence is the public routing half of the latest completed host
// deploy. It contains no PEM or key bytes.
type HostDeployEvidence struct {
	AgentID     string
	IdentityID  string
	Fingerprint string
	// PredecessorFingerprint is the last certificate this same agent proved
	// serving on the target before the successor job. Certificate issuance
	// ancestry can differ after a rollback, so it cannot authorize restore.
	PredecessorFingerprint string
}

// LastSuccessfulHostDeployEvidence returns the exact host agent and public
// successor identity for targetID. That agent owns the encrypted predecessor;
// the predecessor is selected from this agent's last confirmed serving receipt,
// even when the successor's issuance chain or SAN names a different leaf.
//
// Two jobs can install a host certificate. connector.deploy carries an already
// issued fingerprint in its immutable payload. endpoint.renew generates the key
// on the host and therefore learns its fingerprint only after the control plane
// signs that exact job's CSR. For the second path, the certificate row's
// agentcsr:<job>:<slot>:... issuance key is the durable public join. Slot 0
// survives claim recovery; an older issued job may use its last claim attempt. Treating
// only connector.deploy as a host deploy makes every host-generated renewal
// impossible to roll back even though the same agent retained its predecessor.
func (s *Store) LastSuccessfulHostDeployEvidence(ctx context.Context, tenantID, targetID string) (HostDeployEvidence, bool, error) {
	return s.hostDeployEvidence(ctx, tenantID, targetID, false)
}

// ErrHostDeliveryUnsettled means the host may already be serving a new
// certificate while the last completed job still names the previous one.
var ErrHostDeliveryUnsettled = errors.New("the host is finishing a certificate change on this target. Retry after the host job completes")

// SettledHostDeployEvidence selects the completed delivery for an operator
// decision. The report handler uses LastSuccessfulHostDeployEvidence to
// reconcile a failed verification before closing its own claim.
func (s *Store) SettledHostDeployEvidence(ctx context.Context, tenantID, targetID string) (HostDeployEvidence, bool, error) {
	return s.hostDeployEvidence(ctx, tenantID, targetID, true)
}

func (s *Store) hostDeployEvidence(ctx context.Context, tenantID, targetID string, requireSettled bool) (HostDeployEvidence, bool, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return HostDeployEvidence{}, false, nil
	}
	var out HostDeployEvidence
	var currentJobID int64
	var deliveredAt time.Time
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if requireSettled {
			var changing bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM outbox WHERE tenant_id=$1 AND status='pending'
				AND destination IN ('connector.deploy','endpoint.renew','connector.rollback')
				AND required_agent_role IN ('host','host_led') AND claimed_by_agent_id IS NOT NULL
				AND claim_completed_at IS NULL AND agent_recalled_at IS NULL
				AND convert_from(payload,'UTF8')::jsonb->>'target_id'=$2)`,
				tenantID, targetID).Scan(&changing); err != nil {
				return err
			}
			if changing {
				return ErrHostDeliveryUnsettled
			}
		}
		// The reference form of a key names its job by the tenant's keyed
		// reference, which only the application can compute: hand the SQL the
		// references of this target's host renewal jobs.
		refIDs, refTexts, err := agentCSRTargetJobRefsTx(ctx, tx, tenantID, targetID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx,
			`WITH host_jobs AS (
			     SELECT job.id, job.destination, job.payload, job.claim_attempts,
			            job.claimed_by_agent_id, job.delivered_at
			       FROM outbox job
			      WHERE job.tenant_id = $1
			        AND job.destination IN ('connector.deploy', 'endpoint.renew')
			        AND job.status = 'delivered'
			        AND job.delivered_at IS NOT NULL
			        AND job.required_agent_role IN ('host', 'host_led')
			        AND job.claimed_by_agent_id IS NOT NULL
			        AND convert_from(job.payload, 'UTF8')::jsonb ->> 'target_id' = $2
			 ), routed AS (
			     SELECT job.id, job.claimed_by_agent_id,
			            COALESCE(convert_from(job.payload, 'UTF8')::jsonb ->> 'identity_id', '') AS identity_id,
			            CASE
			              WHEN job.destination = 'connector.deploy' THEN
			                COALESCE(convert_from(job.payload, 'UTF8')::jsonb ->> 'fingerprint', '')
			              ELSE COALESCE((
			                SELECT cert.fingerprint
			                  FROM certificates cert
			                 WHERE cert.tenant_id = $1
				   AND (cert.issuance_idempotency_key LIKE format('agentcsr:%s:0:%%', job.id)
				     OR cert.issuance_idempotency_key LIKE format('agentcsr:%s:%s:%%', job.id, job.claim_attempts)
				     OR (split_part(cert.issuance_idempotency_key, ':', 1) = 'agentcsr'
				         AND split_part(cert.issuance_idempotency_key, ':', 2) = 'v2'
				         AND split_part(cert.issuance_idempotency_key, ':', 3) =
				             (SELECT m.ref FROM unnest($3::bigint[], $4::text[]) AS m(id, ref) WHERE m.id = job.id)
				         AND split_part(cert.issuance_idempotency_key, ':', 4) IN ('0', job.claim_attempts::text)))
			                 ORDER BY cert.created_at DESC, cert.id DESC
			                 LIMIT 1
			              ), '')
			            END AS fingerprint,
			            job.delivered_at
			       FROM host_jobs job
			 )
			 SELECT claimed_by_agent_id::text, identity_id, fingerprint, id, delivered_at
			   FROM routed
			  ORDER BY delivered_at DESC, id DESC
			  LIMIT 1`, tenantID, targetID, refIDs, refTexts).Scan(&out.AgentID, &out.IdentityID, &out.Fingerprint, &currentJobID, &deliveredAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The host retained the bytes it replaced, not necessarily the
		// certificate named by the successor's issuance ReplacesID edge. A
		// previous successful rollback is a common reason for that difference.
		// Restrict the predecessor to this exact agent, target and identity.
		// The predecessor is the last certificate a host agent proved serving
		// on this target for the same identity before the successor job. It is
		// restricted to this exact agent first; when this agent has no earlier
		// delivery (a re-enrolled agent, or a first deploy over a pre-trstctl
		// install), the latest delivery by any host agent is used, because the
		// agent adopts the pair it found installed before its first deploy
		// (A45) and refuses the restore itself if it did not retain it.
		// A replacement binding moves a destination to a new identity, for example
		// when its certificate authority changes. What the replaced identity served
		// there is what this host replaced, so it counts as this identity's own.
		lineage, err := replacedIdentityLineageTx(ctx, tx, tenantID, out.IdentityID)
		if err != nil {
			return err
		}
		for _, agentPredicate := range []string{
			"AND prior_job.claimed_by_agent_id = $4::uuid",
			"AND prior_job.claimed_by_agent_id IS NOT NULL AND $4::uuid IS NOT NULL",
		} {
			err = tx.QueryRow(ctx, `
			SELECT receipt.fingerprint
			  FROM connector_delivery_receipts receipt
			  JOIN outbox prior_job ON prior_job.tenant_id = $1 AND prior_job.id = receipt.outbox_id
			  JOIN certificates cert ON cert.tenant_id = $1 AND cert.fingerprint = receipt.fingerprint
			 WHERE receipt.tenant_id = $1 AND receipt.identity_id::text = ANY($3)
			   `+agentPredicate+`
			   AND prior_job.required_agent_role IN ('host', 'host_led')
			   AND prior_job.status = 'delivered'
			   AND (prior_job.delivered_at < $5
			     OR (prior_job.delivered_at = $5 AND prior_job.id < $6))
			   AND convert_from(prior_job.payload, 'UTF8')::jsonb ->> 'target_id' = $2
			   AND cert.status IN ('active', 'superseded')
			   AND ((receipt.destination = 'connector.rollback' AND receipt.status = 'rolled_back')
			     OR (receipt.destination = 'connector.deploy' AND receipt.status = 'delivered'
			       AND (receipt.reason IN ('agent_delivered', 'agent_delivered_and_verified')
			         AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts failed
			           WHERE failed.tenant_id = receipt.tenant_id
			             AND failed.identity_id = receipt.identity_id
			             AND failed.destination = 'connector.deploy' AND failed.status = 'verify_failed'
			             AND failed.idempotency_key = receipt.idempotency_key || ':verified')
			         -- A listener check that failed at first does not count once a later
			         -- one found that certificate served.
			         OR EXISTS (SELECT 1 FROM connector_delivery_receipts confirmed
			           WHERE confirmed.tenant_id = receipt.tenant_id
			             AND confirmed.identity_id = receipt.identity_id
			             AND confirmed.fingerprint = receipt.fingerprint
			             AND confirmed.destination = 'connector.deploy' AND confirmed.status = 'verified'))))
			 ORDER BY prior_job.delivered_at DESC, prior_job.id DESC
			 LIMIT 1`, tenantID, targetID, lineage, out.AgentID, deliveredAt, currentJobID).Scan(&out.PredecessorFingerprint)
			if !errors.Is(err, pgx.ErrNoRows) {
				break
			}
		}
		if errors.Is(err, pgx.ErrNoRows) {
			// A45: no earlier trstctl delivery. The first deploy's own signed
			// receipt may name the pair the agent found installed and adopted;
			// it is the predecessor when the adopted leaf is in the inventory.
			err = tx.QueryRow(ctx, `
			SELECT receipt.adopted_predecessor_fingerprint
			  FROM connector_delivery_receipts receipt
			  JOIN certificates cert ON cert.tenant_id = $1 AND cert.fingerprint = receipt.adopted_predecessor_fingerprint
			 WHERE receipt.tenant_id = $1 AND receipt.outbox_id = $2
			   AND receipt.destination = 'connector.deploy' AND receipt.status = 'delivered'
			   AND receipt.adopted_predecessor_fingerprint <> ''
			   AND cert.status IN ('active', 'superseded')
			 LIMIT 1`, tenantID, currentJobID).Scan(&out.PredecessorFingerprint)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			err = nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	return out, found, err
}

// maxReplacedIdentities bounds the walk back through the identities one replaced.
const maxReplacedIdentities = 32

// replacedIdentityLineageTx names the identity and every identity it replaced.
func replacedIdentityLineageTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) ([]string, error) {
	lineage := []string{identityID}
	for next := identityID; next != "" && len(lineage) <= maxReplacedIdentities; {
		var replaced string
		// What the host served is history: a replacement that was taken back still replaced it.
		err := tx.QueryRow(ctx, `SELECT coalesce(attributes->>'endpoint_replaces_identity_id', attributes->>'ended_replaces_identity_id', '')
			FROM identities WHERE tenant_id = $1 AND id::text = $2`, tenantID, next).Scan(&replaced)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}
		if next = replaced; next != "" && !slices.Contains(lineage, next) {
			lineage = append(lineage, next)
		} else {
			break
		}
	}
	return lineage, nil
}

// LastSuccessfulHostDeployAgentID is the narrow routing-only view retained for
// callers that do not need certificate replacement evidence.
func (s *Store) LastSuccessfulHostDeployAgentID(ctx context.Context, tenantID, targetID string) (string, bool, error) {
	evidence, found, err := s.LastSuccessfulHostDeployEvidence(ctx, tenantID, targetID)
	return evidence.AgentID, found, err
}

// AgentJobClaimForResult proves that this exact claim generation is still held
// and unexpired before any reported observation is projected.
func (s *Store) AgentJobClaimForResult(ctx context.Context, tenantID, agentID string, jobID int64, attempt int, now time.Time) (AgentJobResultClaim, bool, error) {
	var out AgentJobResultClaim
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT destination, idempotency_key, payload, created_at
			   FROM outbox
			  WHERE tenant_id = $1 AND id = $3
			    AND claimed_by_agent_id = $2::uuid
			    AND claim_attempts = $4
			    AND claim_completed_at IS NULL
			    AND agent_recalled_at IS NULL
			    AND claim_expires_at >= $5`,
			tenantID, agentID, jobID, attempt, now.UTC()).Scan(&out.Destination, &out.IdempotencyKey, &out.Payload, &out.QueuedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found, err = holdForestReadTx(ctx, tx, tenantID, jobID, out.Destination, out.IdempotencyKey)
		if !found {
			out = AgentJobResultClaim{}
		}
		return err
	})
	return out, found, err
}

// LedHostAgentRole is the role on a host job of a run that a person leads. A host agent's
// claim carries it in this release; an older control plane gives it to nobody.
const LedHostAgentRole = "host_led"

// ClaimAgentJobs leases up to limit pending entries on the given destinations to
// one agent, returning what it took.
//
// SKIP LOCKED is the important word: a fleet polling in lockstep must fan out
// across the queue, not serialize on its head. An entry whose lease has expired
// is claimable again, which is how a dead agent's work comes back without anyone
// intervening.
// ConnectorTargetLanePrefix prefixes the outbox effect lane that every deploy or
// rollback of one deployment target shares; the claim below reads it to pause
// work for a disabled target, so the orchestrator derives its lanes from here.
const ConnectorTargetLanePrefix = "connector.bind:target:"

// ClaimAgentJobs leases up to limit pending jobs of the given kinds to agentID.
// roles is the capability set from the agent's CERTIFICATE (epic A2/A3): a row
// stamped with a required_agent_role is handed out only to an agent holding that
// role, a row stamped 'control_plane' is handed to no agent ever, and a row with
// the empty demand follows kind-level rules alone — which is every row enqueued
// before the vantage census existed.
func (s *Store) ClaimAgentJobs(ctx context.Context, tenantID, agentID string, destinations, roles []string, limit int, lease time.Duration, now time.Time) ([]AgentJob, error) {
	return s.claimAgentJobs(ctx, tenantID, agentID, destinations, roles, limit, 0, lease, now)
}

func agentClaimQuotaKey(tenantID, agentID string) string {
	return "agent-claim-quota\x1f" + tenantID + "\x1f" + agentID
}

// ClaimAgentJobsWithQuota counts and claims under one database transaction.
// Independent control planes using the same tenant/agent share this admission
// lock. A competing poll returns no work immediately; it never waits for another
// agent's execution or holds a process-local mutex across receiver I/O.
// Zero maxLiveClaims preserves the existing unlimited quota policy.
func (s *Store) ClaimAgentJobsWithQuota(ctx context.Context, tenantID, agentID string, destinations, roles []string, limit, maxLiveClaims int, lease time.Duration, now time.Time) ([]AgentJob, error) {
	return s.claimAgentJobs(ctx, tenantID, agentID, destinations, roles, limit, maxLiveClaims, lease, now)
}

func (s *Store) claimAgentJobs(ctx context.Context, tenantID, agentID string, destinations, roles []string, limit, maxLiveClaims int, lease time.Duration, now time.Time) ([]AgentJob, error) {
	if limit <= 0 || len(destinations) == 0 || lease <= 0 {
		return nil, nil
	}
	if roles == nil {
		roles = []string{}
	}
	if slices.Contains(roles, "host") {
		roles = append(slices.Clone(roles), LedHostAgentRole)
	}
	now = now.UTC()
	expires := now.Add(lease)

	options := pgx.TxOptions{}
	if maxLiveClaims > 0 {
		// Capacity must see claims committed before admission. Tenant setup
		// can establish a stale snapshot under a nondefault database isolation.
		options.IsoLevel = pgx.ReadCommitted
	}
	var out []AgentJob
	err := s.withTenantTxOptions(ctx, tenantID, options, func(tx pgx.Tx) error {
		if maxLiveClaims > 0 {
			// Take admission before reading capacity and keep it through COMMIT.
			// SKIP LOCKED alone protects rows, not the shared per-agent count.
			var admitted bool
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`,
				agentClaimQuotaKey(tenantID, agentID)).Scan(&admitted); err != nil {
				return err
			}
			if !admitted {
				return nil
			}
			held, err := countLiveAgentClaimsTx(ctx, tx, tenantID, agentID, now)
			if err != nil {
				return err
			}
			remaining := maxLiveClaims - held
			if remaining <= 0 {
				return nil
			}
			if remaining < limit {
				limit = remaining
			}
		}
		// The canonical claim: pick the batch under FOR UPDATE SKIP LOCKED in a
		// CTE, then update exactly those rows. Written as `IN (SELECT ... LIMIT)`
		// the planner is free to re-evaluate the subquery per row, which silently
		// claims the whole queue instead of one batch — a fleet-wide thundering
		// herd hiding behind correct-looking SQL.
		//
		// A blank/legacy lane (or the old destination-wide default) is made unique
		// per job here. Only an explicitly narrower lane serializes work. This
		// preserves batch claiming for pre-lane rows while making modern
		// connector.bind:target:<id> deploy/rollback pairs mutually exclusive.
		rows, err := tx.Query(ctx,
			`WITH eligible AS (
			        SELECT c.id,
			               CASE
			                 WHEN c.effect_lane <> '' AND c.effect_lane <> c.destination THEN c.effect_lane
			                 ELSE 'agent-job:' || c.id::text
			               END AS effective_lane
			          FROM outbox AS c
			         WHERE c.tenant_id = $1
			           AND c.destination = ANY($3::text[])
			           AND c.status = 'pending'
			           AND c.agent_next_attempt_at <= $5
			           AND c.delivered_at IS NULL
			           AND c.claim_completed_at IS NULL
			           AND c.agent_recalled_at IS NULL
			           AND (c.destination <> 'adcs.forest_read' OR starts_with(c.idempotency_key, '`+ADCSForestReadKeyPrefix+`'))
			           AND (c.claimed_by_agent_id IS NULL OR c.claim_expires_at < $5)
			           AND (c.required_agent_role = '' OR c.required_agent_role = ANY($7::text[]))
			           AND (c.required_agent_id IS NULL OR c.required_agent_id = $2::uuid)
			           -- An upgrade order is fetched only while its rollout runs or
			           -- has finished: a paused, halted or superseded one stays
			           -- queued, also for a machine that returns later.
			           AND (c.destination <> 'agent.upgrade' OR split_part(c.idempotency_key, ':', 2) = ANY(ARRAY(
			                 SELECT newest.id::text FROM (
			                        SELECT u.id, u.status FROM agent_upgrade_campaigns AS u
			                         WHERE u.tenant_id = $1 ORDER BY u.created_at DESC, u.id DESC LIMIT 1) AS newest
			                  WHERE newest.status IN ('running', 'complete'))))
			           -- A job with keys in an appliance's HSM goes only to an agent
			           -- that asks for their removal, which only one with that code does.
			           AND CASE WHEN c.destination IN ('endpoint.renew','connector.rollback') AND NOT ('connector.hsm_remove' = ANY($3::text[]))
			                    THEN convert_from(c.payload, 'UTF8')::jsonb ->> 'needs_appliance_hsm' END IS DISTINCT FROM 'true'
			           -- Unassigned host work must never be won by an arbitrary machine.
			           -- Retained legacy rows stay pending until explicitly recovered.
			           AND (c.required_agent_id IS NOT NULL OR
			                (c.required_agent_role NOT IN ('host', 'host_led') AND c.destination <> 'endpoint.renew'))
			           AND NOT EXISTS (
			                 SELECT 1 FROM identities AS i
			                  WHERE i.tenant_id = c.tenant_id
			                    AND i.status IN ('revoked', 'retired', 'handed_over')
			                    AND c.destination IN ('endpoint.renew','connector.deploy')
			                    AND i.id::text = CASE WHEN c.destination IN ('endpoint.renew','connector.deploy')
			                        THEN convert_from(c.payload, 'UTF8')::jsonb ->> 'identity_id' END
			           )
			           AND NOT EXISTS (
			                 SELECT 1 FROM identity_terminal_commands AS terminal
			                  WHERE terminal.tenant_id = c.tenant_id
			                    AND c.destination IN ('endpoint.renew','connector.deploy')
			                    AND terminal.identity_id::text = CASE WHEN c.destination IN ('endpoint.renew','connector.deploy')
			                        THEN convert_from(c.payload, 'UTF8')::jsonb ->> 'identity_id' END
			           )
		           -- A disabled target pauses ordinary deployment work, but an exact
		           -- host containment command must remain claimable: disabling a
		           -- configuration does not stop a compromised live listener.
		           AND NOT EXISTS (
		                 SELECT 1
		                   FROM deployment_targets AS dt
		                  WHERE dt.tenant_id = c.tenant_id
		                    AND NOT dt.enabled
		                    AND c.destination NOT IN ('endpoint.contain', 'endpoint.purge', 'connector.takedown')
		                    AND (c.effect_lane = '`+ConnectorTargetLanePrefix+`' || dt.id::text
			                         OR (c.destination = 'endpoint.renew' AND dt.id::text =
			                             CASE WHEN c.destination = 'endpoint.renew'
			                                  THEN convert_from(c.payload, 'UTF8')::jsonb->>'target_id' END))
			           )
			           -- A step or an offer of an ordered rollout goes out only while the
			           -- destination that it names is there and switched on. The job that
			           -- tells an agent to forget a run always does.
			           AND CASE WHEN c.destination IN ('rollout.step','rollout.offer') THEN
			                 CASE WHEN convert_from(c.payload, 'UTF8')::jsonb ->> 'forget' = 'true' THEN true
			                 ELSE convert_from(c.payload, 'UTF8')::jsonb -> 'target' ->> 'target_id' = ANY(ARRAY(
			                        SELECT on_target.id::text FROM deployment_targets AS on_target
			                         WHERE on_target.tenant_id = $1 AND on_target.enabled)) END
			               ELSE true END
			           -- While a run of an ordered rollout is paused, no work of it is sent,
			           -- also none that was queued before.
			           AND CASE WHEN c.destination IN ('rollout.step','rollout.offer','rollout.observe','endpoint.renew') THEN
			                 coalesce(coalesce(convert_from(c.payload, 'UTF8')::jsonb -> 'ref' ->> 'run_id',
			                                   convert_from(c.payload, 'UTF8')::jsonb -> 'rollout' -> 'ref' ->> 'run_id')
			                          <> ALL(ARRAY(SELECT paused.id::text FROM ordered_rollout_runs AS paused
			                                        WHERE paused.tenant_id = $1 AND paused.status = 'paused')), true)
			               ELSE true END
			           AND NOT EXISTS (
			                 SELECT 1
			                   FROM outbox AS held
			                  WHERE held.tenant_id = c.tenant_id
			                    AND CASE
			                          WHEN held.effect_lane <> '' AND held.effect_lane <> held.destination THEN held.effect_lane
			                          ELSE 'agent-job:' || held.id::text
			                        END =
			                        CASE
			                          WHEN c.effect_lane <> '' AND c.effect_lane <> c.destination THEN c.effect_lane
			                          ELSE 'agent-job:' || c.id::text
			                        END
			                    AND held.status = 'pending'
			                    AND held.delivered_at IS NULL
			                    AND held.claim_completed_at IS NULL
			                    AND held.claimed_by_agent_id IS NOT NULL
			                    AND held.claim_expires_at >= $5
			           )
			 ), lane_heads AS (
			        SELECT DISTINCT ON (effective_lane) id, effective_lane
			          FROM eligible
			         ORDER BY effective_lane, id
			 ), claimable AS (
			        SELECT c.id
			          FROM outbox AS c
			          JOIN lane_heads AS h ON h.id = c.id
			         -- Ready turns age across independent lanes, including retained retry IDs.
			         -- The legacy 1970 retry default must not outrank a job's creation.
			         ORDER BY GREATEST(c.created_at, c.agent_next_attempt_at), c.id
			         LIMIT $4
			         FOR UPDATE OF c SKIP LOCKED
			 )
			 UPDATE outbox AS o
			    SET claimed_by_agent_id = $2::uuid,
			        claim_expires_at    = $6,
			        agent_next_attempt_at = $5,
			        claim_attempts      = o.claim_attempts + 1
			   FROM claimable AS k
			  WHERE o.id = k.id
			  RETURNING o.id, o.tenant_id::text, o.destination, o.payload, o.idempotency_key,
			            o.attempts, o.claim_attempts, o.claim_expires_at, o.created_at, o.effect_lane`,
			tenantID, agentID, destinations, limit, now, expires, roles)
		if err != nil {
			return err
		}
		defer rows.Close()
		var lanes []string
		for rows.Next() {
			var lane string
			var job AgentJob
			if err := rows.Scan(&job.ID, &job.TenantID, &job.Destination, &job.Payload,
				&job.IdempotencyKey, &job.Attempts, &job.ClaimAttempts, &job.ClaimExpiresAt, &job.CreatedAt, &lane); err != nil {
				return err
			}
			out = append(out, job)
			lanes = append(lanes, lane)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Preserve each exact recipient before returning its payload. Lease
		// reclamation may clear the current holder, but cannot erase authority
		// to report that this original remote executor has stopped.
		admitted := out[:0]
		for i, job := range out {
			current, err := admitApplicationReadbackTx(ctx, tx, job, lanes[i], now)
			if err != nil {
				return err
			}
			if !current {
				continue
			}
			current, err = admitHostDeliveryRetryTx(ctx, tx, job)
			if err != nil {
				return err
			}
			if !current {
				continue
			}
			current, err = holdForestReadTx(ctx, tx, tenantID, job.ID, job.Destination, job.IdempotencyKey)
			if err != nil {
				return err
			}
			if !current {
				if _, err := tx.Exec(ctx, `UPDATE outbox SET status='cancelled',agent_recalled_at=$3,last_error='adcs_forest_read_stopped',
                    claimed_by_agent_id=NULL,claim_expires_at=NULL WHERE tenant_id=$1 AND id=$2 AND status='pending'`, tenantID, job.ID, now); err != nil {
					return err
				}
				continue
			}
			admitted = append(admitted, job)
			if _, err := tx.Exec(ctx, `INSERT INTO agent_job_attempt_bindings
			 (tenant_id, job_id, attempt, agent_id, destination) VALUES ($1,$2,$3,$4,$5)`,
				tenantID, job.ID, job.ClaimAttempts, agentID, job.Destination); err != nil {
				return err
			}
		}
		out = admitted
		return nil
	})
	return out, err
}

// AgentUpgradeOrderStopped says whether an upgrade order belongs to a rollout
// that no longer gives it out.
func (s *Store) AgentUpgradeOrderStopped(ctx context.Context, tenantID string, jobID int64) (bool, error) {
	var stopped bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		stopped, err = stoppedUpgradeOrderTx(ctx, tx, tenantID, jobID)
		return err
	})
	return stopped, err
}

// stoppedUpgradeOrderTx says whether an upgrade order belongs to a rollout that
// no longer gives it out: paused, halted or superseded.
func stoppedUpgradeOrderTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64) (bool, error) {
	var stopped bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM outbox AS o
		 WHERE o.tenant_id=$1 AND o.id=$2
		   AND NOT split_part(o.idempotency_key, ':', 2) = ANY(ARRAY(
		       SELECT newest.id::text FROM (
		              SELECT u.id, u.status FROM agent_upgrade_campaigns AS u
		               WHERE u.tenant_id=$1 ORDER BY u.created_at DESC, u.id DESC LIMIT 1) AS newest
		        WHERE newest.status IN ('running', 'complete'))))`, tenantID, jobID).Scan(&stopped)
	return stopped, err
}

var errAgentClaimExpiredDuringExtension = errors.New("store: agent claim expired while extending")

// ExtendAgentJobClaim pushes a lease out while the agent is still working. It
// only moves a lease the caller actually holds: an agent cannot extend another
// agent's claim, which is what keeps "the holder is alive" a real statement.
// Admission contention is retryable, not proof that the lease was taken back.
// Database time after every row/update wait is authoritative; a captured request
// time may refuse a lease sooner, but can never revive one that expired in a wait.
func (s *Store) ExtendAgentJobClaim(ctx context.Context, tenantID, agentID string, jobID int64, attempt int, now, until time.Time) (bool, error) {
	var extended bool
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var admitted bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`,
			agentClaimQuotaKey(tenantID, agentID)).Scan(&admitted); err != nil {
			return err
		}
		if !admitted {
			return fmt.Errorf("%w: agent claim admission", ErrDatastoreBusy)
		}
		var destination, key string
		var payload []byte
		err := tx.QueryRow(ctx, `SELECT destination, idempotency_key, payload FROM outbox
		 WHERE tenant_id=$1 AND id=$2 AND claimed_by_agent_id=$3::uuid
		 AND claim_attempts=$4 AND claim_completed_at IS NULL
		 AND agent_recalled_at IS NULL
		 AND status='pending' AND claim_expires_at IS NOT NULL`, tenantID, jobID, agentID, attempt).Scan(&destination, &key, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if current, err := holdForestReadTx(ctx, tx, tenantID, jobID, destination, key); err != nil || !current {
			return err
		}
		if destination == "agent.upgrade" {
			// An agent holds its order while it downloads and, with maintenance
			// windows, for days. A rollout that was paused or halted meanwhile
			// takes it back: the claim is not extended, and the agent installs
			// nothing.
			stopped, err := stoppedUpgradeOrderTx(ctx, tx, tenantID, jobID)
			if err != nil || stopped {
				return err
			}
		}
		if destination == "connector.rollback" {
			// Lock identity/certificate before the outbox row, matching enqueue.
			// A successful renewal is the agent's fresh pre-execution check.
			if err := s.checkConnectorRollbackPayloadTx(ctx, tx, tenantID, payload); err != nil {
				return err
			}
		}
		// Preserve identity/certificate-before-outbox ordering. Read the exact
		// original deadline only after this attempt's row lock is acquired.
		var originalExpiry time.Time
		if err := tx.QueryRow(ctx, `SELECT claim_expires_at FROM outbox
		 WHERE tenant_id=$1 AND id=$2 AND claimed_by_agent_id=$3::uuid
		 AND claim_attempts=$4 AND claim_completed_at IS NULL
		 AND agent_recalled_at IS NULL AND status='pending'
		 AND claim_expires_at IS NOT NULL FOR UPDATE`, tenantID, jobID, agentID, attempt).Scan(&originalExpiry); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var checkedAt time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantID, jobID).Scan(&checkedAt); err != nil {
			return err
		}
		if !originalExpiry.After(now.UTC()) || !originalExpiry.After(checkedAt) {
			return errAgentClaimExpiredDuringExtension
		}
		if !until.After(checkedAt) {
			return fmt.Errorf("%w: requested claim extension elapsed during admission", ErrDatastoreBusy)
		}
		tag, err := tx.Exec(ctx,
			`UPDATE outbox
			    SET claim_expires_at = $4
			  WHERE tenant_id = $1
			    AND id = $3
			    AND claimed_by_agent_id = $2::uuid
			    AND claim_completed_at IS NULL
			    AND agent_recalled_at IS NULL
			    AND status = 'pending'
			    AND claim_attempts = $5
			    AND claim_expires_at > $6`,
			tenantID, agentID, jobID, until.UTC(), attempt, checkedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		// An UPDATE may itself wait in a trigger. Checking the newly extended
		// deadline would hide expiry of the original authority during that wait.
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantID, jobID).Scan(&checkedAt); err != nil {
			return err
		}
		if !originalExpiry.After(checkedAt) {
			// Return an error inside the callback so the UPDATE is rolled back.
			// Converting this to false before rollback would commit the revival.
			return errAgentClaimExpiredDuringExtension
		}
		if !until.After(checkedAt) {
			return fmt.Errorf("%w: requested claim extension elapsed during update", ErrDatastoreBusy)
		}
		extended = true
		return nil
	})
	if errors.Is(err, errAgentClaimExpiredDuringExtension) {
		return false, nil
	}
	return extended && err == nil, err
}

// ReleaseAgentJob hands a job back after a failed attempt, recording why. The
// entry becomes claimable after a bounded delay, by this agent or another.
// Retry delay doubles from 5 seconds to a 60-second ceiling, with jitter between
// half and all of that delay. Transient outages remain recoverable without a
// tight signing/failure loop. A renewal waits at most a tenth of what is left of the
// certificate it replaces, so that a repair in the last minutes still comes in time; once that
// certificate has ended, the ordinary pace holds. The deadline is independent of dispatcher deferral.
//
// The persisted reason is a closed-set marker, never the agent's own words. An
// agent executes against systems that may echo the credential it was just given
// back in an error string; persisting arbitrary agent text here would turn that
// into a durable, unwipeable secret in PostgreSQL (AN-8) — the same reason the
// dispatcher's own delivery errors are a closed set.
func (s *Store) ReleaseAgentJob(ctx context.Context, tenantID, agentID string, jobID int64, attempt int, reason string, now time.Time) (bool, error) {
	var released bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE outbox
			    SET claimed_by_agent_id = NULL,
			        claim_expires_at    = NULL,
			        attempts            = attempts + 1,
			        agent_next_attempt_at = $6::timestamptz +
			            interval '1 second' * LEAST(60, 5 * power(2, LEAST(GREATEST(claim_attempts - 1, 0), 4)), (
			              SELECT GREATEST(5, extract(epoch FROM replaced.not_after - $6::timestamptz) / 10) FROM certificates replaced
			               WHERE replaced.tenant_id = $1 AND replaced.not_after > $6::timestamptz
			                 AND replaced.id::text = CASE WHEN outbox.destination = 'endpoint.renew'
			                   THEN convert_from(outbox.payload, 'UTF8')::jsonb->>'predecessor_certificate_id' END
			            )) * (0.5 + random() * 0.5),
			        last_error          = $4
			  WHERE tenant_id = $1
			    AND id = $3
			    AND claimed_by_agent_id = $2::uuid
			    AND claim_attempts = $5
			    AND status = 'pending'
			    AND claim_expires_at > $6
			    AND claim_completed_at IS NULL`,
			tenantID, agentID, jobID, agentFailureReason(reason), attempt, now.UTC())
		if err != nil {
			return err
		}
		released = tag.RowsAffected() == 1
		return nil
	})
	return released, err
}

// ReclaimExpiredAgentJobs returns lapsed leases to the queue and reports how many
// it freed. An agent that is killed, partitioned, or simply stops calling home
// leaves work behind; without this the work waits for a machine that is never
// coming back.
func (s *Store) ReclaimExpiredAgentJobs(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.SystemPool().Exec(ctx,
		//trstctl:system-query — cross-tenant by design: the leader sweeps lapsed agent claims for every tenant so a dead agent's work returns to its own tenant's queue. It reads and clears lease bookkeeping only, never payloads.
		`UPDATE outbox
		    SET claimed_by_agent_id = NULL,
		        claim_expires_at    = NULL
		  WHERE claimed_by_agent_id IS NOT NULL
		    AND claim_completed_at IS NULL
		    AND claim_expires_at < $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// AgentJobQueueDepth is per-destination claim health for the operations surface:
// how much work is waiting, how much is in flight, and how old the oldest
// unclaimed entry is. Counts only — never payloads, never tenant identifiers.
type AgentJobQueueDepth struct {
	Destination       string
	Pending           int
	Claimed           int
	OldestUnclaimedAt *time.Time
}

// AgentJobQueueDepths reports process-wide job-ledger health across every tenant.
// It is deliberately shaped like the existing bulkhead surface: an operator needs
// to know the fabric is moving without being handed anyone's data to know it.
func (s *Store) AgentJobQueueDepths(ctx context.Context, destinations []string) ([]AgentJobQueueDepth, error) {
	if len(destinations) == 0 {
		return nil, nil
	}
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: process-wide queue depth for the operations surface. It aggregates counts and one timestamp per destination; no tenant id, payload or credential leaves this query.
		`SELECT destination,
		        count(*) FILTER (WHERE claimed_by_agent_id IS NULL)::int,
		        count(*) FILTER (WHERE claimed_by_agent_id IS NOT NULL)::int,
		        min(created_at) FILTER (WHERE claimed_by_agent_id IS NULL)
		   FROM outbox
		  WHERE destination = ANY($1::text[])
		    AND status = 'pending'
		    AND delivered_at IS NULL
		  GROUP BY destination
		  ORDER BY destination`, destinations)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentJobQueueDepth
	for rows.Next() {
		var d AgentJobQueueDepth
		if err := rows.Scan(&d.Destination, &d.Pending, &d.Claimed, &d.OldestUnclaimedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AgentFailureReason values are the only failure strings persisted on an outbox
// row from an agent report. The agent's own description travels to the operator
// through the event log, where it is attributable to a named agent and a job, and
// never becomes an unbounded string on the queue itself.
const (
	AgentFailureReported = "agent_reported_failure"
	AgentFailureUnstated = "agent_reported_failure_no_detail"
)

func agentFailureReason(detail string) string {
	if detail == "" {
		return AgentFailureUnstated
	}
	return AgentFailureReported
}

// AgentJobRedemption is the record of one just-in-time credential hand-over
// (epic A3): which agent redeemed which job attempt, when it expires, and the
// public reference the console shows. Never the material itself.
type AgentJobRedemption struct {
	AuditRef  string
	ExpiresAt time.Time
}

// RedeemAgentJobCredential authorizes exactly one credential hand-over for one
// job attempt. In a single statement it (a) verifies the caller CURRENTLY holds
// the job's claim lease at the presented attempt, and (b) inserts the redemption
// row keyed (tenant, job, attempt) — so a replay, a raced lease steal, or a
// stale attempt all insert nothing and return ok=false with no distinguishing
// detail. The row is the audit trail: append-only, RLS-confined, its expiry
// bound to the claim lease so redeemed material can never outlive the claim.
//
// AgentPeerAuthorization contains only verified certificate facts. It is used
// again in the hand-over transaction so a certificate replaced during secret
// resolution cannot redeem against a stale precheck.
type AgentPeerAuthorization struct {
	Serial, Fingerprint string
	Roles               []string
}

// binding is the caller-computed, non-secret digest tying this redemption to
// the exact work it authorizes; it is stored as evidence, not consulted as a
// key. roles come only from the verified peer certificate. The same transaction
// that records the one-time hand-over rechecks the row's current role demand.
func (s *Store) RedeemAgentJobCredential(
	ctx context.Context,
	tenantID, agentID string,
	jobID int64,
	attempt int,
	expected AgentJobForRedemption,
	binding []byte,
	now time.Time,
	peer AgentPeerAuthorization,
) (AgentJobRedemption, bool, error) {
	var out AgentJobRedemption
	ok := false
	var host struct {
		TargetID   string `json:"target_id"`
		IdentityID string `json:"identity_id"`
		Connector  string `json:"connector"`
	}
	if expected.Destination == "endpoint.renew" || (expected.Destination == "connector.rollback" && expected.RequiredAgentID != "") {
		if json.Unmarshal(expected.Payload, &host) != nil || host.TargetID == "" || expected.RequiredAgentID != agentID {
			return out, false, nil
		}
	}
	if expected.Destination == "connector.deploy" && json.Unmarshal(expected.Payload, &host) != nil {
		return out, false, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// The terminal transition and credential handoff take the same
		// per-identity lock. Whichever commits first defines whether this
		// attempt may receive material; a read-only precheck would race.
		if host.IdentityID != "" {
			if err := lockUpsertArbiterTx(ctx, tx, "identity_terminal_commands", tenantID, host.IdentityID); err != nil {
				return err
			}
		}
		if expected.Destination == "connector.rollback" {
			if err := s.checkConnectorRollbackPayloadTx(ctx, tx, tenantID, expected.Payload); err != nil {
				if errors.Is(err, ErrUnsafeRollback) {
					return nil
				}
				return err
			}
		}
		if current, err := holdForestReadTx(ctx, tx, tenantID, jobID, expected.Destination, expected.IdempotencyKey); err != nil || !current {
			return err
		}
		scanErr := tx.QueryRow(ctx,
			`WITH held AS (
			        SELECT o.id, o.claim_attempts, o.claim_expires_at
			          FROM outbox AS o
			         WHERE o.tenant_id = $1
			           AND o.id = $2
			           AND o.status = 'pending'
			           AND o.destination = $7
			           AND o.idempotency_key = $8
			           AND o.payload = $9
			           AND COALESCE(o.required_agent_id::text, '') = $10
			           AND o.claimed_by_agent_id = $3::uuid
			           AND o.claim_completed_at IS NULL
			           AND o.agent_recalled_at IS NULL
			           AND o.claim_expires_at > $6
			           AND o.claim_attempts = $4
			   AND (o.required_agent_role = '' OR o.required_agent_role = ANY($14::text[]))
			   AND EXISTS (
			       SELECT 1 FROM agent_certificate_bindings b
			        WHERE b.tenant_id=$1 AND b.agent_id=$3::uuid
			          AND b.serial=$15 AND b.fingerprint=$16 AND b.not_after > $6
			   )
			           AND ($11::text = '' OR EXISTS (
			               SELECT 1 FROM deployment_targets dt
			                WHERE dt.tenant_id = $1 AND dt.id::text = $11
			                  AND dt.enabled AND dt.type = $12
			                  -- The exact host assignment binds only work that demands
			                  -- a host agent. A network relay redeems for an appliance
			                  -- or cloud-store target that names no host executor, and
			                  -- the row's role plus the target's enabled type and (for
			                  -- a rollback) its reviewed config are what bind it (A59).
			                  -- Assigned work redeems only for the agent the target's
			                  -- reviewed config names. "executor": "agent" is not
			                  -- asked for: it chooses where the key is generated, and a
			                  -- host target whose key the control plane generates
			                  -- redeems that sealed key the same way.
			                  AND ((o.required_agent_role NOT IN ('host', 'host_led') AND $10::text = '') OR
			                       dt.config->>'required_agent_id' = o.claimed_by_agent_id::text)
			                  AND ($7 <> 'connector.rollback' OR
			                       dt.config - 'auto_rollback_on_verify_failure' =
			                       (convert_from($9, 'UTF8')::jsonb->'target_config') - 'auto_rollback_on_verify_failure')
			           ))
			           AND NOT EXISTS (
			               SELECT 1 FROM identities i
			                WHERE i.tenant_id = $1 AND i.id::text = $13
			                  AND i.status IN ('revoked', 'retired', 'handed_over')
			           )
			   AND NOT EXISTS (
			       SELECT 1 FROM identity_terminal_commands terminal
			        WHERE terminal.tenant_id = $1 AND terminal.identity_id::text = $13
			   )
			 ), ins AS (
			    INSERT INTO agent_job_credential_redemptions
			           (tenant_id, job_id, attempt, agent_id, binding, expires_at)
			    SELECT $1, held.id, held.claim_attempts, $3::uuid, $5, held.claim_expires_at
			      FROM held
			    -- Any conflicting ledger identity refuses the redemption,
			    -- including its separately generated public audit reference.
			    ON CONFLICT DO NOTHING
			    RETURNING audit_ref::text, expires_at
			 )
			 SELECT audit_ref, expires_at FROM ins`,
			tenantID, jobID, agentID, attempt, binding, now.UTC(), expected.Destination,
			expected.IdempotencyKey, expected.Payload, expected.RequiredAgentID, host.TargetID, host.Connector, host.IdentityID, peer.Roles, peer.Serial, peer.Fingerprint).
			Scan(&out.AuditRef, &out.ExpiresAt)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		ok = true
		return nil
	})
	return out, ok, err
}

// AgentJobRedemptionRefusalReason classifies, AFTER a refused redemption, why it
// was refused — for the audit event only. The wire answer is always the same
// coarse denial; these reasons never reach the agent, so an attacker probing the
// endpoint cannot map the claim table's state from refusal shapes.
func (s *Store) AgentJobRedemptionRefusalReason(
	ctx context.Context,
	tenantID, agentID string,
	jobID int64,
	attempt int,
	now time.Time,
) (string, error) {
	reason := AgentRedemptionRefusedLeaseNotHeld
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var redeemed bool
		if scanErr := tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM agent_job_credential_redemptions
			     WHERE tenant_id = $1 AND job_id = $2 AND attempt = $3
			 )`, tenantID, jobID, attempt).Scan(&redeemed); scanErr != nil {
			return scanErr
		}
		if redeemed {
			reason = AgentRedemptionRefusedReplayed
			return nil
		}
		var held bool
		if scanErr := tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM outbox
			     WHERE tenant_id = $1 AND id = $2
			       AND claimed_by_agent_id = $3::uuid
			       AND claim_completed_at IS NULL
			       AND claim_expires_at > $4
			 )`, tenantID, jobID, agentID, now.UTC()).Scan(&held); scanErr != nil {
			return scanErr
		}
		if held {
			// The lease is held but the attempt number does not match: the
			// caller presented a stale claim generation.
			reason = AgentRedemptionRefusedAttemptStale
		}
		return nil
	})
	return reason, err
}

// Closed-set refusal reasons for the redemption audit event. Like the job
// failure markers, these are the only strings that may describe a refusal in
// durable state.
const (
	AgentRedemptionRefusedReplayed     = "redemption_replayed"
	AgentRedemptionRefusedLeaseNotHeld = "redemption_lease_not_held"
	AgentRedemptionRefusedAttemptStale = "redemption_attempt_stale"
)

// AgentJobForRedemption is the row material the redemption handler needs to
// resolve a claimed job's credential references: never handed to the agent —
// the payload here is still sealed.
type AgentJobForRedemption struct {
	// ID is the exact operational claim whose current attempt may redeem.
	ID                int64
	RequiredAgentID   string
	RequiredAgentRole string
	Destination       string
	IdempotencyKey    string
	Payload           []byte
	ClaimAttempts     int
}

// GetAgentJobForRedemption loads a job's sealed payload if — at this instant —
// agentID holds its live claim. This is a fail-fast PREcheck and a data read;
// the atomic single-use authorization is RedeemAgentJobCredential, which
// re-verifies holdership in the same statement as the redemption insert.
func (s *Store) GetAgentJobForRedemption(
	ctx context.Context,
	tenantID, agentID string,
	jobID int64,
	now time.Time,
) (AgentJobForRedemption, bool, error) {
	var out AgentJobForRedemption
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx,
			`SELECT destination, idempotency_key, payload, claim_attempts,
			        COALESCE(required_agent_id::text, ''), required_agent_role
			   FROM outbox
			  WHERE tenant_id = $1 AND id = $2
			    AND claimed_by_agent_id = $3::uuid
			    AND status = 'pending'
			    AND claim_completed_at IS NULL
			    AND agent_recalled_at IS NULL
			    AND claim_expires_at > $4`,
			tenantID, jobID, agentID, now.UTC()).
			Scan(&out.Destination, &out.IdempotencyKey, &out.Payload, &out.ClaimAttempts,
				&out.RequiredAgentID, &out.RequiredAgentRole)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		out.ID = jobID
		var err error
		found, err = holdForestReadTx(ctx, tx, tenantID, jobID, out.Destination, out.IdempotencyKey)
		if !found {
			out = AgentJobForRedemption{}
		}
		return err
	})
	return out, found, err
}

// AgentJobAttemptRedeemedCredential reports whether ANY attempt of this job has
// redeemed credential material. It is what decides whether an agent's own words
// may enter the tenant's permanent history: an agent that has held a credential
// can echo it back, and no redactor recognizes a short appliance password.
func (s *Store) AgentJobAttemptRedeemedCredential(ctx context.Context, tenantID string, jobID int64) (bool, error) {
	redeemed := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM agent_job_credential_redemptions
			     WHERE tenant_id = $1 AND job_id = $2
			 )`, tenantID, jobID).Scan(&redeemed)
	})
	return redeemed, err
}

// AgentJobRedemptionPosture is process-wide credential-redemption health for the
// operations surface (epic A3). Counts and one age only — never a tenant, an
// agent, a job, a reference name or a value.
type AgentJobRedemptionPosture struct {
	// Live is the number of redemptions whose authorization has not yet lapsed.
	// Each one is a credential currently held by some relay: the single most
	// operationally interesting number this epic produces.
	Live int
	// Total is every redemption ever recorded.
	Total int
	// OldestLiveAt is when the oldest still-live redemption was granted. A
	// redemption older than the maximum lease means a relay is holding material
	// past a claim that should have lapsed — the shape of a stuck attempt.
	OldestLiveAt *time.Time
}

// AgentJobRedemptions reads redemption posture for the operations surface.
func (s *Store) AgentJobRedemptions(ctx context.Context, now time.Time) (AgentJobRedemptionPosture, error) {
	var out AgentJobRedemptionPosture
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: process-wide credential-redemption health for the operations surface. It returns two counts and one timestamp; no tenant id, agent id, job id, reference name or credential value leaves this query.
		`SELECT count(*) FILTER (WHERE expires_at > $1)::int,
		        count(*)::int,
		        min(redeemed_at) FILTER (WHERE expires_at > $1)
		   FROM agent_job_credential_redemptions`, now.UTC()).
		Scan(&out.Live, &out.Total, &out.OldestLiveAt)
	return out, err
}

// AgentJobSignedOtherCSR reports whether this durable job has already had a
// DIFFERENT CSR signed, including by an older attempt-indexed issuer.
//
// It reads the certificates table rather than a new ledger, because the
// certificate IS the record: every issuance against an agent's CSR is stamped
// with an idempotency key of the form `agentcsr:<jobID>:<slot>:<digest>`, so
// the existence of such a row is the fact we need and there is nothing to keep
// in sync.
//
// DIFFERENT is the load-bearing word. Two cases look alike and must not be
// treated alike:
//
//   - The same CSR arriving twice is a RETRY — the agent's first call timed out
//     and it is asking again for the certificate belonging to the key it still
//     holds. Refusing that would lose the certificate for a live key over a
//     network blip, so it must replay the cached issuance.
//   - A different CSR on this job is the abuse: the CSR-derived idempotency
//     key makes every new key a new issuance, so a reclaimed job could
//     otherwise mint certificates without limit.
//
// The bound is per JOB: the host retains one encrypted CSR/key across claims.
// The query covers historical attempt-indexed keys as well as slot zero.
func (s *Store) AgentJobSignedOtherCSR(ctx context.Context, tenantID string, jobID int64, idempotencyKey, externalCAID string) (bool, error) {
	// The external worker records its exact result under the same CSR key
	// plus the authority namespace before host custody is recorded under the
	// base key. Either row belongs to this request, not a different CSR. Only
	// the authority pinned by the served job is accepted; no prefix wildcard.
	allowedKeys := []string{idempotencyKey}
	if externalCAID != "" {
		allowedKeys = append(allowedKeys, idempotencyKey+":external-ca:"+externalCAID)
	}
	signed := false
	// Whole job segments, both shapes. A nil reference (a job that cannot be
	// referenced) matches no reference-shaped key.
	legacySegment, refSegment := agentCSRJobKeyArgs(tenantID, jobID)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM certificates
			     WHERE tenant_id = $1
			       AND split_part(issuance_idempotency_key, ':', 1) = 'agentcsr'
			       AND (split_part(issuance_idempotency_key, ':', 2) = $2
			         OR (split_part(issuance_idempotency_key, ':', 2) = 'v2'
			             AND split_part(issuance_idempotency_key, ':', 3) = $4::text))
			       AND NOT (issuance_idempotency_key = ANY($3::text[]))
			 )`, tenantID, legacySegment, allowedKeys, refSegment).Scan(&signed)
	})
	return signed, err
}

// AgentJobBeganOtherCSR reports whether the signing of another request than the one of
// idempotencyKey was begun for this job. A signing leaves its idempotency claim or its leaf
// template before the certificate exists, and an external authority's request stays in the
// queue until it answers; none of them has a certificate row yet.
func (s *Store) AgentJobBeganOtherCSR(ctx context.Context, tenantID string, jobID int64, idempotencyKey string) (bool, error) {
	legacy, ref := agentCSRJobSegments(tenantID, jobID)
	jobs := []string{agentCSRKeyPrefix + legacy + ":"}
	if ref != "" {
		jobs = append(jobs, agentCSRKeyPrefix+agentCSRV2Tag+":"+ref+":")
	}
	begun := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM idempotency_keys k, unnest($2::text[]) AS job(prefix)
			     WHERE k.tenant_id = $1 AND strpos(k.key, job.prefix) > 0 AND strpos(k.key, $3) = 0
			 ) OR EXISTS (
			    SELECT 1 FROM outbox o, unnest($2::text[]) AS job(prefix)
			     WHERE o.tenant_id = $1 AND o.destination = 'external-ca.issue'
			       AND strpos(o.idempotency_key, job.prefix) > 0 AND strpos(o.idempotency_key, $3) = 0
			 )`, tenantID, jobs, idempotencyKey).Scan(&begun)
	})
	return begun, err
}

// AgentJobSignedRequestKey returns the idempotency key under which the control
// plane signed this durable job's one request (PANOS-O1), so a reclaim whose
// appliance already installed that certificate can be handed back the signed
// result. An external authority's row carries the same key plus its authority
// namespace; both name the one request. found is false when nothing was signed
// for the job, and more than one request fails closed: a job signs one.
func (s *Store) AgentJobSignedRequestKey(ctx context.Context, tenantID string, jobID int64) (string, bool, error) {
	var keys []string
	legacySegment, refSegment := agentCSRJobKeyArgs(tenantID, jobID)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT DISTINCT split_part(issuance_idempotency_key, ':external-ca:', 1)
			   FROM certificates
			  WHERE tenant_id = $1
			    AND split_part(issuance_idempotency_key, ':', 1) = 'agentcsr'
			    AND (split_part(issuance_idempotency_key, ':', 2) = $2
			      OR (split_part(issuance_idempotency_key, ':', 2) = 'v2'
			          AND split_part(issuance_idempotency_key, ':', 3) = $3::text))`, tenantID, legacySegment, refSegment)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	if err != nil {
		return "", false, err
	}
	switch len(keys) {
	case 0:
		return "", false, nil
	case 1:
		return keys[0], true, nil
	}
	return "", false, fmt.Errorf("%w: agent job %d has more than one signed request", ErrIdempotencyConflict, jobID)
}

// HasPendingAgentJob reports whether an unfinished job of this kind is already
// queued for the tenant. The CMDB relay scheduler uses it to keep ONE sync in
// flight: stacking identical reads behind an unclaimed job would have the
// eventual relay replay a backlog against the instance (I2).
func (s *Store) HasPendingAgentJob(ctx context.Context, tenantID, destination string) (bool, error) {
	var pending bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM outbox
			     WHERE tenant_id = $1 AND destination = $2
			       AND status IN ('pending', 'processing')
			       AND claim_completed_at IS NULL
			)`, tenantID, destination).Scan(&pending)
	})
	return pending, err
}

// HasPendingMDMSyncJob reports whether this provider already has unfinished
// estate-read work. Intune and Jamf share the mdm.sync destination so network
// relays can advertise one closed capability, but they are separate bulkhead
// lanes: an unavailable Intune tenant must not stop a healthy Jamf read.
//
// The provider comes from the durable outbox intent, not a mutable schedule or
// an agent report. The producer controls this JSON, so a row that cannot decode
// is a broken mdm.sync intent and fails the scheduler closed instead of silently
// stacking more work behind it.
func (s *Store) HasPendingMDMSyncJob(ctx context.Context, tenantID, provider string) (bool, error) {
	if tenantID == "" || provider == "" {
		return false, errors.New("store: pending MDM sync lookup requires tenant and provider")
	}
	var pending bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM outbox
			     WHERE tenant_id = $1
			       AND destination = 'mdm.sync'
			       AND status IN ('pending', 'processing')
			       AND claim_completed_at IS NULL
			       AND convert_from(payload, 'UTF8')::jsonb ->> 'mdm' = $2
			)`, tenantID, provider).Scan(&pending)
	})
	return pending, err
}

// HasPendingTicketSyncJob keeps one page in flight per named provider source.
// Providers and names share the relay capability, but never a queue lane.
func (s *Store) HasPendingTicketSyncJob(ctx context.Context, tenantID, system string, names ...string) (bool, error) {
	if tenantID == "" || (system != "servicenow" && system != "jira") {
		return false, errors.New("store: pending ticket sync lookup requires tenant and known system")
	}
	var pending bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM outbox
			     WHERE tenant_id = $1
			       AND destination = 'ticket.sync'
			       AND status IN ('pending', 'processing')
			       AND claim_completed_at IS NULL
			       AND convert_from(payload, 'UTF8')::jsonb ->> 'system' = $2
			       AND coalesce(nullif(convert_from(payload, 'UTF8')::jsonb ->> 'schedule', ''), 'default') = $3
			       AND coalesce(convert_from(payload, 'UTF8')::jsonb ->> 'config_revision', '') =
			           (SELECT config_revision FROM ticket_intake_schedules
			            WHERE tenant_id = $1 AND system = $2 AND name = $3)
			)`, tenantID, system, intakeScheduleName(names)).Scan(&pending)
	})
	return pending, err
}

// StampOutboxAgentRole sets the required agent role on a pending, unclaimed
// outbox row whose executor was decided after enqueue: a right-size operation
// whose binding names a network relay (A64). A claimed or terminal row is left
// alone; the caller re-reads the row before relying on the stamp.
func (s *Store) StampOutboxAgentRole(ctx context.Context, tenantID string, outboxID int64, role string) (bool, error) {
	var stamped bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// The dispatcher calls this while it holds the row's own delivery lease
		// (status processing); a row an agent has claimed is never restamped.
		tag, err := tx.Exec(ctx, `UPDATE outbox SET required_agent_role = $3
		   WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'processing')
		     AND claimed_by_agent_id IS NULL AND COALESCE(required_agent_role, '') <> $3`, tenantID, outboxID, role)
		if err != nil {
			return err
		}
		stamped = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: stamp outbox agent role: %w", err)
	}
	return stamped, nil
}

// AgentLiveClaim is one job an agent holds under an unexpired lease (A67): the
// per-agent drill-down behind the aggregate claimed count on Operations.
type AgentLiveClaim struct {
	JobID          int64
	Destination    string
	Attempt        int
	ClaimExpiresAt time.Time
}

// LiveAgentClaims lists, keyed by agent row id, the jobs each agent in the
// tenant holds under an unexpired lease. Identity and lease bookkeeping only;
// never a payload.
func (s *Store) LiveAgentClaims(ctx context.Context, tenantID string, now time.Time) (map[string][]AgentLiveClaim, error) {
	out := map[string][]AgentLiveClaim{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT claimed_by_agent_id::text, id, destination, claim_attempts, claim_expires_at
			   FROM outbox
			  WHERE tenant_id = $1
			    AND claimed_by_agent_id IS NOT NULL
			    AND claim_completed_at IS NULL
			    AND delivered_at IS NULL
			    AND claim_expires_at > $2
			  ORDER BY claim_expires_at, id`, tenantID, now.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var agentID string
			var claim AgentLiveClaim
			if err := rows.Scan(&agentID, &claim.JobID, &claim.Destination, &claim.Attempt, &claim.ClaimExpiresAt); err != nil {
				return err
			}
			out[agentID] = append(out[agentID], claim)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CountLiveAgentClaims is the per-agent quota's denominator (A66): how many
// leases this one agent holds right now.
func (s *Store) CountLiveAgentClaims(ctx context.Context, tenantID, agentID string, now time.Time) (int, error) {
	var held int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		held, err = countLiveAgentClaimsTx(ctx, tx, tenantID, agentID, now.UTC())
		return err
	})
	return held, err
}

// The read-only fleet view and transactional admission use the same denominator.
func countLiveAgentClaimsTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string, now time.Time) (int, error) {
	var held int
	err := tx.QueryRow(ctx,
		`SELECT count(*)::int
		   FROM outbox
		  WHERE tenant_id = $1
		    AND claimed_by_agent_id = $2::uuid
		    AND claim_completed_at IS NULL
		    AND delivered_at IS NULL
		    AND claim_expires_at > $3`, tenantID, agentID, now.UTC()).Scan(&held)
	return held, err
}

// AgentCSRKeyRecorded reports whether a certificate was recorded under the
// agent CSR key exactly, or under it with an external authority's namespace
// (":external-ca:<authority>"). The match is exact text; no wildcard is read
// from the key.
func (s *Store) AgentCSRKeyRecorded(ctx context.Context, tenantID, key string) (bool, error) {
	if strings.TrimSpace(key) == "" {
		return false, nil
	}
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM certificates
			     WHERE tenant_id = $1
			       AND (issuance_idempotency_key = $2
			         OR starts_with(issuance_idempotency_key, $2 || ':external-ca:'))
			 )`, tenantID, key).Scan(&found)
	})
	return found, err
}

// IdempotencyKeysExist reports whether a row exists, in any state (claimed,
// completed or indeterminate), for any of the exact keys. It reads existence
// only; no result is opened.
func (s *Store) IdempotencyKeysExist(ctx context.Context, tenantID string, keys ...string) (bool, error) {
	if len(keys) == 0 {
		return false, nil
	}
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM idempotency_keys WHERE tenant_id = $1 AND key = ANY($2::text[]))`,
			tenantID, keys).Scan(&found)
	})
	return found, err
}
