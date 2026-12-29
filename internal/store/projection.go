// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
)

// This file holds the read-model projection sinks (AN-2). They are the ONLY
// writers of the served domain read model, and they run on the caller's
// tenant-scoped transaction so a projection can share a transaction with the
// orchestrator's outbox enqueue (AN-6). Each sink sets created_at from the
// event's time, so replaying the log reproduces the read model byte-for-byte
// (deterministic), rather than stamping a fresh now() on every rebuild.

// ApplyOwnerCreatedTx projects an owner.created event: it inserts the owner with
// the id and created_at carried by the event. Replaying the event is idempotent.
func (s *Store) ApplyOwnerCreatedTx(ctx context.Context, tx pgx.Tx, o Owner) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO owners
		        (id, tenant_id, kind, name, email, application_id, service,
		         business_unit, environment, escalation_chain, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		 ON CONFLICT (tenant_id, id) DO UPDATE
		    SET kind = EXCLUDED.kind, name = EXCLUDED.name, email = EXCLUDED.email,
		        application_id = EXCLUDED.application_id, service = EXCLUDED.service,
		        business_unit = EXCLUDED.business_unit, environment = EXCLUDED.environment,
		        escalation_chain = EXCLUDED.escalation_chain`,
		o.ID, o.TenantID, string(o.Kind), o.Name, o.Email,
		nullableText(o.ApplicationID), nullableText(o.Service), nullableText(o.BusinessUnit),
		nullableText(o.Environment), nullableJSON(o.EscalationChain), o.CreatedAt)
	return err
}

// ApplyOwnerUpdatedTx projects an owner.updated event. A projection is tolerant:
// applying an update to an owner the log has not yet created is a no-op (the
// preceding owner.created always replays first).
func (s *Store) ApplyOwnerUpdatedTx(ctx context.Context, tx pgx.Tx, o Owner) error {
	_, err := tx.Exec(ctx,
		`UPDATE owners
		    SET kind = $3, name = $4, email = $5,
		        application_id = $6, service = $7, business_unit = $8,
		        environment = $9, escalation_chain = $10,
		        ownership_verified_at = CASE
		          WHEN application_id IS NOT DISTINCT FROM $6
		           AND environment IS NOT DISTINCT FROM $9
		          THEN ownership_verified_at ELSE NULL END,
		        ownership_verified_by = CASE
		          WHEN application_id IS NOT DISTINCT FROM $6
		           AND environment IS NOT DISTINCT FROM $9
		          THEN ownership_verified_by ELSE NULL END,
		        ownership_model_digest = CASE
		          WHEN application_id IS NOT DISTINCT FROM $6
		           AND environment IS NOT DISTINCT FROM $9
		          THEN ownership_model_digest ELSE NULL END,
		        ownership_reattestation_requested_at = CASE
		          WHEN application_id IS NOT DISTINCT FROM $6
		           AND environment IS NOT DISTINCT FROM $9
		          THEN ownership_reattestation_requested_at ELSE NULL END,
		        ownership_reattestation_requested_for = CASE
		          WHEN application_id IS NOT DISTINCT FROM $6
		           AND environment IS NOT DISTINCT FROM $9
		          THEN ownership_reattestation_requested_for ELSE NULL END
		  WHERE tenant_id = $1 AND id = $2`,
		o.TenantID, o.ID, string(o.Kind), o.Name, o.Email,
		nullableText(o.ApplicationID), nullableText(o.Service), nullableText(o.BusinessUnit),
		nullableText(o.Environment), nullableJSON(o.EscalationChain))
	return err
}

// ApplyOwnerUpdatedLegacyTx applies the historical v1 payload, which did not
// carry an application model. Treating its missing fields as empty would erase
// data when a retained v1 update replays after a migrated/imported row.
func (s *Store) ApplyOwnerUpdatedLegacyTx(ctx context.Context, tx pgx.Tx, o Owner) error {
	_, err := tx.Exec(ctx,
		`UPDATE owners SET kind = $3, name = $4, email = $5
		  WHERE tenant_id = $1 AND id = $2`,
		o.TenantID, o.ID, string(o.Kind), o.Name, o.Email)
	return err
}

// ApplyOwnershipAttestedTx verifies the digest against the projection state at
// this exact log position before granting deployment authority. A stale event
// is a no-op: it cannot grant authority or block replay of the shared log.
func (s *Store) ApplyOwnershipAttestedTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, ownerID, attestedBy, modelDigest string,
	at time.Time,
) error {
	var owner Owner
	if err := tx.QueryRow(ctx,
		`SELECT coalesce(application_id, ''), coalesce(environment, '')
		   FROM owners WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, ownerID).
		Scan(&owner.ApplicationID, &owner.Environment); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	want, err := OwnerModelDigest(owner)
	if err != nil {
		return err
	}
	if strings.TrimSpace(attestedBy) == "" {
		return fmt.Errorf("store: ownership attestation does not match the current owner model")
	}
	if modelDigest != want {
		return nil
	}
	_, err = tx.Exec(ctx,
		`UPDATE owners
		    SET ownership_verified_at = $4, ownership_verified_by = $3,
		        ownership_model_digest = $5,
		        ownership_reattestation_requested_at = NULL,
		        ownership_reattestation_requested_for = NULL
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, ownerID, attestedBy, at, modelDigest)
	return err
}

func (s *Store) ApplyOwnerReattestationRequestedTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, ownerID string,
	verifiedFor *time.Time,
	dueAt, requestedAt time.Time,
	cadence time.Duration,
) error {
	wantDue := requestedAt.UTC()
	if verifiedFor != nil {
		wantDue = verifiedFor.UTC().Add(cadence)
	}
	if cadence <= 0 || !dueAt.Equal(wantDue) {
		return fmt.Errorf("store: owner re-attestation request does not match its exact due ownership edge")
	}
	_, err := tx.Exec(ctx,
		`UPDATE owners
		    SET ownership_reattestation_requested_at = $4,
		        ownership_reattestation_requested_for = $3
		 WHERE tenant_id = $1 AND id = $2
		    AND ownership_verified_at IS NOT DISTINCT FROM $3`,
		tenantID, ownerID, verifiedFor, requestedAt)
	return err
}

// ApplyAgentUpgradeCampaignOpenedTx projects agent.upgrade.campaign.opened (A5).
func (s *Store) ApplyAgentUpgradeCampaignOpenedTx(ctx context.Context, tx pgx.Tx, tenantID, id, version, createdBy string, artifacts []byte, soakSeconds int, at time.Time) error {
	// Target-less ON CONFLICT DO NOTHING on purpose: besides the primary key the
	// table has the one-active-campaign partial index. The command refuses a second
	// open before appending (DP2-048), but a log that already carries such an
	// event must project through instead of wedging the durable tail: the loser is
	// absorbed, its id was never returned to a caller, and replaying the winner
	// converges the same way.
	_, err := tx.Exec(ctx,
		`INSERT INTO agent_upgrade_campaigns (id, tenant_id, target_version, created_by, artifacts, soak_seconds, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
		id, tenantID, version, createdBy, artifacts, soakSeconds, at)
	return err
}

// ApplyAgentUpgradeReportedTx records an agent's upgrade self-report.
func (s *Store) ApplyAgentUpgradeReportedTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string, report []byte) error {
	_, err := tx.Exec(ctx, `UPDATE agents SET upgrade_report = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, agentID, report)
	return err
}

// ApplyAgentUpgradeCampaignPacingTx records how a campaign paces itself, as
// its opening event says.
func (s *Store) ApplyAgentUpgradeCampaignPacingTx(ctx context.Context, tx pgx.Tx, tenantID, id string, batch int, windows []byte, previous string) error {
	_, err := tx.Exec(ctx,
		`UPDATE agent_upgrade_campaigns
		    SET batch_size = nullif($3, 0), windows = $4, previous_version = nullif($5, '')
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, batch, windows, previous)
	return err
}

// ApplyAgentUpgradeCampaignAdvancedTx projects a campaign state change (A5).
//
// halted_at_ring is only ever SET, never cleared by an advance: it is the
// record of which ring stopped the rollout, and Resume restarts there. Clearing
// it on resume would lose the one fact needed to restart correctly.
//
// dispatched_ring IS cleared whenever the campaign enters running. Entering
// running is what "the current ring should have jobs" means, and clearing the
// stamp is what makes the sweep dispatch them — including a re-dispatch of the
// same ring after a resume, which is required: the agent whose failure halted
// the round needs a fresh job after the fix, and the old round's receipts must
// stop counting.
//
// A decision that stays in the same ring entry changes only the reason: the
// same ring (an empty current_ring is the first ring, where a campaign opens)
// and the same status, or a pending campaign starting to run. The soak (A70)
// records its reason this way, and must neither clear the stamp, which would
// re-dispatch the ring it is soaking, nor move updated_at, which is when an
// observe-only campaign entered the ring and so where its soak starts.
func (s *Store) ApplyAgentUpgradeCampaignAdvancedTx(ctx context.Context, tx pgx.Tx, tenantID, id, status, currentRing, haltedAtRing, reason string) error {
	_, err := tx.Exec(ctx,
		`UPDATE agent_upgrade_campaigns
		    SET status = $3, current_ring = $4,
		        generation = CASE WHEN status = 'halted' AND $3 = 'running' THEN coalesce(dispatch_round, 0) + 1 ELSE generation END,
		        halted_at_ring = CASE WHEN $5 <> '' THEN $5 ELSE halted_at_ring END,
		        dispatched_ring = CASE WHEN $3 = 'running' AND NOT (current_ring IN ('', $4) AND status IN ($3, 'pending'))
		                               THEN NULL ELSE dispatched_ring END,
		        reason = $6,
		        updated_at = CASE WHEN current_ring IN ('', $4) AND (status = $3 OR (status = 'pending' AND $3 = 'running'))
		                          THEN updated_at ELSE now() END
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, status, currentRing, haltedAtRing, reason)
	return err
}

// UpgradeDispatchJob names one dispatched agent and its outbox job key (A5).
type UpgradeDispatchJob struct {
	AgentID string
	JobKey  string
}

// ApplyAgentUpgradeRingDispatchedTx projects agent.upgrade.ring.dispatched (A5).
//
// Replay-safe twice over: dispatch rows land ON CONFLICT DO NOTHING (the PK is
// the event's own identity), and the campaign's round only moves FORWARD — a
// replayed round cannot drag dispatch_round backward past a later one.
func (s *Store) ApplyAgentUpgradeRingDispatchedTx(ctx context.Context, tx pgx.Tx, tenantID, campaignID, ring string, round int, jobs []UpgradeDispatchJob, at time.Time) error {
	for _, j := range jobs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO agent_upgrade_dispatches (tenant_id, campaign_id, round, ring, agent_id, job_key, dispatched_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)
			 ON CONFLICT (tenant_id, campaign_id, round, agent_id) DO NOTHING`,
			tenantID, campaignID, round, ring, j.AgentID, j.JobKey, at); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx,
		`UPDATE agent_upgrade_campaigns
		    SET dispatch_round = $3, dispatched_ring = $4,
		        -- Orders are leaving, so a recorded reason to wait is over.
		        reason = '',
		        status = CASE WHEN status = 'complete' THEN status ELSE 'running' END,
		        current_ring = CASE WHEN status = 'complete' THEN current_ring ELSE $4 END,
		        updated_at = CASE WHEN dispatch_round = $3 AND current_ring = $4 THEN updated_at ELSE now() END
		  WHERE tenant_id = $1 AND id = $2 AND coalesce(dispatch_round, 0) <= $3`,
		tenantID, campaignID, round, ring)
	return err
}

// ApplyAgentUpgradeRingAssignedTx places an agent in a rollout ring (A5).
func (s *Store) ApplyAgentUpgradeRingAssignedTx(ctx context.Context, tx pgx.Tx, tenantID, agentID, ring string) error {
	_, err := tx.Exec(ctx,
		`UPDATE agents SET upgrade_ring = nullif($3, '') WHERE tenant_id = $1 AND id = $2`, tenantID, agentID, ring)
	return err
}

// ApplyIssuanceRequestOpenedTx projects an issuance.request.opened event (I3).
func (s *Store) ApplyIssuanceRequestOpenedTx(ctx context.Context, tx pgx.Tx, r IssuanceRequest) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO issuance_requests
		   (id, tenant_id, subject, owner_id, profile, issuer_source, issuer_id, issuer_name,
		    csr_pem, requester, justification, origin, ticket_ref, ticket_source, status, expires_at, created_at)
		 VALUES ($1, $2, $3, nullif($4, '')::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'requested', $15, $16)
		 ON CONFLICT (id) DO NOTHING`,
		r.ID, r.TenantID, r.Subject, r.OwnerID, r.Profile, r.IssuerSource, r.IssuerID, r.IssuerName,
		r.CSRPEM, r.Requester, r.Justification, r.Origin, r.TicketRef, r.TicketSource, r.ExpiresAt, r.CreatedAt)
	return err
}

// ApplyIssuanceRequestDecidedTx projects an issuance.request.decided event (I3).
//
// The WHERE clause pins the expected prior status, so a replay or a concurrent
// second decision cannot overwrite a decision that already landed. A denial
// silently becoming an approval because two reviewers clicked at once is the
// failure this guards.
func (s *Store) ApplyIssuanceRequestDecidedTx(ctx context.Context, tx pgx.Tx, tenantID, id, status, decidedBy, reason, identityID string, at time.Time, csrDigests ...string) error {
	return s.ApplyIssuanceRequestDecisionTx(ctx, tx, tenantID, id, status, decidedBy, reason, identityID, false, at, csrDigests...)
}

// ApplyIssuanceRequestDecisionTx is ApplyIssuanceRequestDecidedTx with the
// recorded single-operator mark. Replay trusts the mark; it never re-checks the
// tenant's live standing.
func (s *Store) ApplyIssuanceRequestDecisionTx(ctx context.Context, tx pgx.Tx, tenantID, id, status, decidedBy, reason, identityID string, soleOperator bool, at time.Time, csrDigests ...string) error {
	if len(csrDigests) > 1 {
		return ErrIdempotencyConflict
	}
	if len(csrDigests) == 1 && csrDigests[0] != "" {
		var csrPEM string
		if err := tx.QueryRow(ctx, `SELECT csr_pem FROM issuance_requests WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&csrPEM); err != nil {
			return err
		}
		der, err := crypto.PublicCSRDER([]byte(csrPEM))
		if err != nil || crypto.SHA256Hex(der) != csrDigests[0] {
			return ErrIdempotencyConflict
		}
	}
	var identity any
	if status == "approved" || status == "issued" {
		if parsed, err := uuid.Parse(identityID); err == nil {
			identity = parsed.String()
		}
	}
	_, err := tx.Exec(ctx,
		`UPDATE issuance_requests
		    SET status = $3, decided_by = $4, decision_reason = $5,
		        identity_id = coalesce((SELECT i.id FROM identities i
		                                  WHERE i.tenant_id = $1 AND i.id = $6::uuid), identity_id),
		        decided_at = $7, sole_operator = $8, updated_at = now()
		  WHERE tenant_id = $1 AND id = $2
		    AND status IN ('requested', 'approved')`,
		tenantID, id, status, decidedBy, reason, identity, at, soleOperator)
	return err
}

// ApplyIssuanceRequestPreparedTx links one approved request to the deterministic
// requested identity that will travel through the ordinary guarded mint path.
// The status remains approved: preparation is not issuance.
func (s *Store) ApplyIssuanceRequestPreparedTx(ctx context.Context, tx pgx.Tx, tenantID, id, identityID string) error {
	_, err := tx.Exec(ctx,
		`UPDATE issuance_requests
		    SET identity_id = $3::uuid, updated_at = now()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'approved'
		    AND (identity_id IS NULL OR identity_id = $3::uuid)`,
		tenantID, id, identityID)
	return err
}

// ApplyIssuanceRequestIssuedTx closes a prepared request only after the caller
// proved that its linked identity reached issued. Reviewer and issuance actor
// are separate columns because they are separate security facts.
func (s *Store) ApplyIssuanceRequestIssuedTx(ctx context.Context, tx pgx.Tx, tenantID, id, identityID, issuedBy string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE issuance_requests
		    SET status = 'issued', identity_id = $3::uuid,
		        issued_by = $4, issued_at = $5, updated_at = now()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'approved'
		    AND identity_id = $3::uuid`,
		tenantID, id, identityID, issuedBy, at)
	return err
}

// ApplyOwnershipConflictResolvedTx closes an ownership disagreement (I2).
//
// The WHERE pins resolved_at IS NULL, so a second operator resolving the same
// row cannot overwrite the first one's judgment. Two people closing a conflict
// with different reasons and the later one silently winning is exactly what the
// queue exists to prevent.
func (s *Store) ApplyOwnershipConflictResolvedTx(ctx context.Context, tx pgx.Tx, tenantID, id, by, resolution string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE owner_ownership_conflicts
		    SET resolved_at = $4, resolution = $5
		  WHERE tenant_id = $1 AND id = $2 AND resolved_at IS NULL
		    AND $3 <> ''`,
		tenantID, id, by, at, resolution)
	return err
}

// ApplyOwnershipReconciledTx projects an ownership.reconciled event (I2).
//
// It writes BOTH halves in one transaction: the fields the reconcile was
// allowed to set, stamped with where they came from, and the disagreements it
// refused. Splitting them would let a crash leave an estate whose ownership had
// changed with no record of what was overruled to change it.
//
// Conflicts are appended, never replaced. A disagreement that was recorded last
// week and still stands is the same problem, and clearing the queue on each
// sync would make a persistent conflict look freshly discovered every time.
func (s *Store) ApplyOwnershipReconciledTx(ctx context.Context, tx pgx.Tx, tenantID, sourceEventID, ownerID string,
	fields map[string]string, source, sourceRef string, observed time.Time, conflicts []OwnershipConflict) error {
	if len(fields) > 0 {
		// Only the four application-model columns are reachable from a
		// reconcile. An external source may describe what an asset is FOR; it
		// may not rename an owner or change who to email, because those are
		// this system's own identity for the owner.
		if _, err := tx.Exec(ctx,
			`UPDATE owners
			    SET application_id = coalesce($3, application_id),
			        service        = coalesce($4, service),
			        business_unit  = coalesce($5, business_unit),
			        environment    = coalesce($6, environment),
			        ownership_source = $7, ownership_source_ref = $8,
			        ownership_source_observed_at = $9
			  WHERE tenant_id = $1 AND id = $2`,
			tenantID, ownerID,
			nullableText(fields["application_id"]), nullableText(fields["service"]),
			nullableText(fields["business_unit"]), nullableText(fields["environment"]),
			nullableText(source), nullableText(sourceRef), observed); err != nil {
			return err
		}
	}
	for _, c := range conflicts {
		if err := lockUpsertArbiterTx(ctx, tx, "owner_ownership_conflicts", tenantID, sourceEventID, c.Field); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO owner_ownership_conflicts
			   (tenant_id, source_event_id, owner_id, field, current_value, current_source,
			    incoming_value, incoming_source, incoming_ref, current_attested)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			 ON CONFLICT (tenant_id, source_event_id, field)
			 WHERE source_event_id IS NOT NULL DO NOTHING`,
			tenantID, nullableText(sourceEventID), c.OwnerID, c.Field, c.CurrentValue, c.CurrentSource,
			c.IncomingValue, c.IncomingSource, c.IncomingRef, c.CurrentAttested); err != nil {
			return err
		}
	}
	return nil
}

// ApplyCMDBScheduleConfiguredTx projects a cmdb.schedule.configured event (I2).
//
// A new instruction resets only the IN-PROGRESS sweep: its old cursor describes
// a different query or instance and cannot be resumed safely. The last terminal
// run stays visible as historical evidence until the new sweep completes.
func (s *Store) ApplyCMDBScheduleConfiguredTx(ctx context.Context, tx pgx.Tx, tenantID string, in CMDBReconcileSchedule) error {
	if err := lockUpsertArbiterTx(ctx, tx, "cmdb_reconcile_schedules", tenantID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO cmdb_reconcile_schedules (tenant_id, instance_url, token_ref, ci_query, allow_private_endpoint, interval_seconds, enabled, execution)
		 VALUES ($1, $2, $3, $4, false, $5, $6, 'relay')
		 ON CONFLICT (tenant_id) DO UPDATE SET
		   instance_url = EXCLUDED.instance_url, token_ref = EXCLUDED.token_ref,
		   ci_query = EXCLUDED.ci_query, allow_private_endpoint = EXCLUDED.allow_private_endpoint,
		   interval_seconds = EXCLUDED.interval_seconds,
		   enabled = EXCLUDED.enabled, execution = EXCLUDED.execution,
		   current_sweep_id = NULL, sweep_started_at = NULL, last_attempt_at = NULL,
		   after_sys_id = '', read_count = 0, expected_count = NULL,
		   pages_completed = 0, coverage_complete = false,
		   removed_count = 0, changed_count = 0, last_error = '', updated_at = now()`,
		tenantID, in.InstanceURL, in.TokenRef, in.CIQuery, in.IntervalSeconds, in.Enabled)
	return err
}

// DeleteOwnerTx projects an owner.deleted event.
func (s *Store) DeleteOwnerTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM owners WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	return err
}

// ApplyIssuerCreatedTx projects an issuer.created event.
func (s *Store) ApplyIssuerCreatedTx(ctx context.Context, tx pgx.Tx, i Issuer) error {
	chain := i.Chain
	if chain == nil {
		chain = []string{}
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO issuers (id, tenant_id, kind, name, chain, public_key, internal, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (tenant_id, id) DO UPDATE
		    SET kind = EXCLUDED.kind, name = EXCLUDED.name, chain = EXCLUDED.chain,
		        public_key = EXCLUDED.public_key, internal = EXCLUDED.internal`,
		i.ID, i.TenantID, string(i.Kind), i.Name, chain, i.PublicKey, i.Internal, i.CreatedAt)
	return err
}

// ApplyIdentityCreatedTx projects an identity.created event in its initial
// lifecycle status; later identity.* transitions update the status via
// SetIdentityStatusTx.
func (s *Store) ApplyIdentityCreatedTx(ctx context.Context, tx pgx.Tx, it Identity) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO identities
		        (id, tenant_id, kind, name, owner_id, issuer_id, status, not_before, not_after, attributes, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11)
		 ON CONFLICT (tenant_id, id) DO UPDATE
		    SET kind = EXCLUDED.kind, name = EXCLUDED.name, owner_id = EXCLUDED.owner_id,
		        issuer_id = EXCLUDED.issuer_id, not_before = EXCLUDED.not_before,
		        not_after = EXCLUDED.not_after, attributes = EXCLUDED.attributes`,
		it.ID, it.TenantID, string(it.Kind), it.Name, it.OwnerID, it.IssuerID,
		it.Status, it.NotBefore, it.NotAfter, jsonbOrEmpty(it.Attributes), it.CreatedAt)
	return err
}

// ApplyCertificateRecordedTx projects a certificate.recorded event. The
// inventory is keyed by (tenant, fingerprint): re-recording the same certificate
// refreshes the existing row (keeping its original id and created_at), so two
// events collapse to one row deterministically. When the event carries
// replaces_id, the same transaction also supersedes that predecessor; successor
// creation and predecessor retirement are one replay step, so a crash or replay
// before a later lifecycle/audit event cannot leave two active certificates.
func (s *Store) ApplyCertificateRecordedTx(ctx context.Context, tx pgx.Tx, c Certificate) error {
	if err := s.ValidateCertificateIssuanceBindingTx(ctx, tx, c.TenantID, c); err != nil {
		return err
	}
	if err := validateBrokerIssuance(c); err != nil {
		return err
	}
	c.FillLeafFacts()
	sans := c.SANs
	if sans == nil {
		sans = []string{}
	}
	certDER := c.CertificateDER
	if certDER == nil {
		certDER = []byte{}
	}
	certPEM := c.CertificatePEM
	if certPEM == nil {
		certPEM = []byte{}
	}
	issuanceResponse := c.IssuanceResponse
	if issuanceResponse == nil {
		issuanceResponse = []byte{}
	}
	if c.ReplacesID != nil && *c.ReplacesID == c.ID {
		return fmt.Errorf("certificate successor %s cannot replace itself", c.ID)
	}
	// replaces_id is carried when this certificate is the successor of a
	// renewal/rotation (CORRECT-002); nil on a first issuance. Projecting it here
	// keeps the predecessor link reconstructable from the log on a Rebuild().
	// There are two legitimate uniqueness paths: an exact redelivery conflicts on
	// id, while re-recording the same certificate with a fresh event id conflicts on
	// (tenant_id, fingerprint). A targeted ON CONFLICT clause can lose the inline
	// projector versus durable-tailer race when PostgreSQL observes the other unique
	// index first. Ignore either insert conflict, then converge through the tenant +
	// fingerprint key below. A true id reuse with a different fingerprint is detected
	// explicitly instead of being swallowed.
	tag, err := tx.Exec(ctx,
		`INSERT INTO certificates
		        (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint,
		         key_algorithm, not_before, not_after, deployment_location, source, certificate_der, certificate_pem, issuance_response,
		         issuance_idempotency_key, issuance_request_binding, replaces_id, created_at,
		         -- B5/B2: whose process generated this certificate's private key.
		         -- The column existed and the issuing paths set the value, but
		         -- this INSERT never listed it, so every projected certificate
		         -- recorded an empty custody origin. A custody claim that lives
		         -- in the code and not in the row is not auditable, which is the
		         -- entire reason the column exists.
		         key_origin, key_storage, key_exportable, key_generated_by, validity_anchor, issuing_external_ca_id,
		         key_origin_derivation, key_origin_proof_event_id,
		         -- A244-L4: the enrollment path that issued it.
		         enrollment_protocol, key_bits, signature_algorithm, issuance_profile, imported)
		 -- The owner that the event names may be deleted by now, for example while the request
		 -- waited at an external CA. The certificate is real either way: it is recorded without an
		 -- owner and is listed as one that nobody answers for. The event keeps the owner it named.
		 VALUES ($1, $2, (SELECT o.id FROM owners o WHERE o.tenant_id = $2 AND o.id = $3::uuid), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33)
		 ON CONFLICT DO NOTHING`,
		c.ID, c.TenantID, c.OwnerID, c.Subject, sans, c.Issuer, c.Serial, c.Fingerprint,
		c.KeyAlgorithm, c.NotBefore, c.NotAfter, c.DeploymentLocation, c.Source, certDER, certPEM, issuanceResponse,
		c.IssuanceIdempotencyKey, c.IssuanceRequestBinding, c.ReplacesID, c.CreatedAt,
		c.KeyOrigin, c.KeyStorage, c.KeyExportable, c.KeyGeneratedBy, c.ValidityAnchor, c.IssuingExternalCAID,
		c.KeyOriginDerivation, c.KeyOriginProofEventID, c.EnrollmentProtocol, c.KeyBits, c.SignatureAlgorithm, c.IssuanceProfile, c.Imported)
	if err != nil {
		return err
	}
	// INSERT runs both metadata-order triggers and supplies all the scalar
	// facts. Only a uniqueness conflict needs to merge into a retained row.
	if tag.RowsAffected() == 1 {
		return finishCertificateRecordingTx(ctx, tx, c, true)
	}
	tag, err = tx.Exec(ctx,
		`UPDATE certificates
		    SET owner_id = CASE WHEN $28::boolean THEN owner_id ELSE (SELECT o.id FROM owners o WHERE o.tenant_id = $1 AND o.id = $2::uuid) END,
		        proposed_owner_id = CASE WHEN NOT $28::boolean AND $2::uuid IS NOT NULL THEN NULL ELSE proposed_owner_id END,
		        subject = CASE WHEN $28::boolean THEN subject ELSE $3 END,
		        -- An observation never replaces what is known, but it fills what a
		        -- first record left empty: names, key size and signature algorithm.
		        sans = CASE WHEN $28::boolean AND cardinality(sans) > 0 THEN sans ELSE $4 END,
		        issuer = CASE WHEN $28::boolean THEN issuer ELSE $5 END,
		        serial = CASE WHEN $28::boolean THEN serial ELSE $6 END,
		        key_algorithm = CASE WHEN $28::boolean THEN key_algorithm ELSE $8 END,
		        not_before = CASE WHEN NOT $28::boolean AND validity_anchor IS NULL THEN $9 ELSE not_before END,
		        not_after = CASE WHEN NOT $28::boolean AND validity_anchor IS NULL THEN $10 ELSE not_after END,
		        validity_anchor = coalesce(validity_anchor, $23),
		        -- C0317: an observation of a certificate trstctl issued fills an empty
		        -- location but never moves a recorded one.
		        deployment_location = CASE WHEN $28::boolean AND issuance_idempotency_key <> '' AND deployment_location <> ''
		          THEN deployment_location ELSE $11 END,
		        source = CASE WHEN $28::boolean OR source = 'ca-signed' THEN source ELSE $12 END,
		        certificate_der = CASE WHEN octet_length($13::bytea) > 0 THEN $13 ELSE certificate_der END,
		        certificate_pem = CASE WHEN octet_length($14::bytea) > 0 THEN $14 ELSE certificate_pem END,
		        issuance_response = CASE WHEN octet_length($15::bytea) > 0 THEN $15 ELSE issuance_response END,
		        issuance_idempotency_key = CASE WHEN $16::text <> '' THEN $16 ELSE issuance_idempotency_key END,
		        issuance_request_binding = CASE WHEN $17::text <> '' THEN $17 ELSE issuance_request_binding END,
		        replaces_id = CASE WHEN $28::boolean THEN replaces_id ELSE $18 END,
		        -- An external CA returns the public certificate before the edge
		        -- collector's CSR correlation supplies the custody fact. Permit
		        -- that one-way UNKNOWN -> KNOWN enrichment, but never erase or
		        -- replace a custody value already retained for this fingerprint.
		        -- Owner decision 2026-10-24: an origin derived from a retained
		        -- pre-custody issuance event ($25 names its rule) fills only an
		        -- empty origin, and a recorded origin replaces a derived one. The
		        -- derivation columns follow whichever value the row keeps.
		        key_origin_derivation = CASE
		          WHEN key_origin = '' AND $19::text <> '' THEN $25
		          WHEN key_origin_derivation <> '' AND $19::text <> '' AND $25::text = '' THEN ''
		          ELSE key_origin_derivation END,
		        key_origin_proof_event_id = CASE
		          WHEN key_origin = '' AND $19::text <> '' THEN $26
		          WHEN key_origin_derivation <> '' AND $19::text <> '' AND $25::text = '' THEN ''
		          ELSE key_origin_proof_event_id END,
		        key_origin = CASE
		          WHEN key_origin = '' AND $19::text <> '' THEN $19
		          WHEN key_origin_derivation <> '' AND $19::text <> '' AND $25::text = '' THEN $19
		          ELSE key_origin END,
		        key_storage = CASE WHEN key_storage = '' AND $20::text <> '' THEN $20 ELSE key_storage END,
		        key_exportable = CASE WHEN key_exportable = '' AND $21::text <> '' THEN $21 ELSE key_exportable END,
		        key_generated_by = CASE WHEN key_generated_by = '' AND $22::text <> '' THEN $22 ELSE key_generated_by END,
		        issuing_external_ca_id = CASE WHEN issuing_external_ca_id = '' AND $24::text <> '' THEN $24 ELSE issuing_external_ca_id END,
		        -- A244-L4: the first recorded enrollment path stays; a later
		        -- record (an observation, a re-record) fills only an empty one.
		        enrollment_protocol = CASE WHEN enrollment_protocol = '' AND $27::text <> '' THEN $27 ELSE enrollment_protocol END,
		        key_bits = CASE WHEN key_bits = 0 THEN $29::integer ELSE key_bits END,
		        signature_algorithm = CASE WHEN signature_algorithm = '' THEN $30::text ELSE signature_algorithm END,
		        issuance_profile = CASE WHEN issuance_profile = '' AND $31::text <> '' THEN $31 ELSE issuance_profile END,
		        imported = CASE WHEN $32::boolean THEN true ELSE imported END
		  WHERE tenant_id = $1 AND fingerprint = $7
		    AND (issuance_idempotency_key NOT LIKE 'broker-issue:%'
		      OR (($16::text = '' OR issuance_idempotency_key = $16)
		        AND ($17::text = '' OR issuance_request_binding = $17)))
		    AND (issuance_idempotency_key NOT LIKE 'issue:transition:%'
		      OR (($16::text = '' OR issuance_idempotency_key = $16)
		        AND (octet_length($14::bytea) = 0 OR octet_length(certificate_pem) = 0 OR certificate_pem = $14)))
		    AND (key_origin = '' OR $19::text = '' OR key_origin = $19 OR $25::text <> ''
		      OR (key_origin_derivation <> '' AND $25::text = ''))
		    AND (key_storage = '' OR $20::text = '' OR key_storage = $20)
		    AND (key_exportable = '' OR $21::text = '' OR key_exportable = $21)
		    AND (key_generated_by = '' OR $22::text = '' OR key_generated_by = $22)
		    AND (issuing_external_ca_id = '' OR $24::text = '' OR issuing_external_ca_id = $24)`,
		c.TenantID, c.OwnerID, c.Subject, sans, c.Issuer, c.Serial, c.Fingerprint,
		c.KeyAlgorithm, c.NotBefore, c.NotAfter, c.DeploymentLocation, c.Source, certDER, certPEM, issuanceResponse,
		c.IssuanceIdempotencyKey, c.IssuanceRequestBinding, c.ReplacesID,
		c.KeyOrigin, c.KeyStorage, c.KeyExportable, c.KeyGeneratedBy, c.ValidityAnchor, c.IssuingExternalCAID,
		c.KeyOriginDerivation, c.KeyOriginProofEventID, c.EnrollmentProtocol, c.ObservationOnly,
		c.KeyBits, c.SignatureAlgorithm, c.IssuanceProfile, c.Imported)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var retainedOrigin, retainedStorage, retainedExportable, retainedGeneratedBy string
		fingerprintErr := tx.QueryRow(ctx,
			`SELECT key_origin, key_storage, key_exportable, key_generated_by
			   FROM certificates WHERE tenant_id = $1 AND fingerprint = $2`,
			c.TenantID, c.Fingerprint).
			Scan(&retainedOrigin, &retainedStorage, &retainedExportable, &retainedGeneratedBy)
		if fingerprintErr == nil {
			custodyConflict := (c.KeyOrigin != "" && retainedOrigin != "" && c.KeyOrigin != retainedOrigin) ||
				(c.KeyStorage != "" && retainedStorage != "" && c.KeyStorage != retainedStorage) ||
				(c.KeyExportable != "" && retainedExportable != "" && c.KeyExportable != retainedExportable) ||
				(c.KeyGeneratedBy != "" && retainedGeneratedBy != "" && c.KeyGeneratedBy != retainedGeneratedBy)
			if custodyConflict {
				return fmt.Errorf("store: certificate projection custody conflicts with retained custody")
			}
		} else if fingerprintErr != pgx.ErrNoRows {
			return fingerprintErr
		}
		var existingFingerprint string
		queryErr := tx.QueryRow(ctx,
			`SELECT fingerprint FROM certificates WHERE tenant_id = $1 AND id = $2`,
			c.TenantID, c.ID).Scan(&existingFingerprint)
		if queryErr == nil {
			return fmt.Errorf("certificate event reuses id %s for fingerprint %q; existing fingerprint is %q", c.ID, c.Fingerprint, existingFingerprint)
		}
		if queryErr != pgx.ErrNoRows {
			return queryErr
		}
		return fmt.Errorf("certificate event reuses id %s outside tenant %s or references an unavailable row", c.ID, c.TenantID)
	}
	return finishCertificateRecordingTx(ctx, tx, c, false)
}

// Broker evidence and predecessor retirement share the recording transaction
// for both a new certificate (added) and a refreshed fingerprint.
func finishCertificateRecordingTx(ctx context.Context, tx pgx.Tx, c Certificate, added bool) error {
	if err := applyBrokerIssuanceTx(ctx, tx, c); err != nil {
		return err
	}
	if err := supersedeRenewedByClientTx(ctx, tx, c, added); err != nil {
		return err
	}
	if added && c.Source == TrustStoreCertificateSource {
		if _, err := tx.Exec(ctx, `UPDATE certificates SET status = '`+CertificateTrustAnchor+`'
			 WHERE tenant_id = $1 AND id = $2 AND status = 'active'`, c.TenantID, c.ID); err != nil {
			return err
		}
	}
	if err := supersedePredecessorTx(ctx, tx, c); err != nil {
		return err
	}
	return retireUnusedCertificatesTx(ctx, tx, c)
}

// supersedePredecessorTx retires the certificate that c replaces, if it names one.
func supersedePredecessorTx(ctx context.Context, tx pgx.Tx, c Certificate) error {
	if c.ReplacesID == nil || *c.ReplacesID == "" {
		return nil
	}
	tag, err := tx.Exec(ctx,
		`UPDATE certificates
		    SET status = 'superseded', renewed_at = $3
		  WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked'`,
		c.TenantID, *c.ReplacesID, c.CreatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	var status string
	if err := tx.QueryRow(ctx,
		`SELECT status FROM certificates WHERE tenant_id = $1 AND id = $2`,
		c.TenantID, *c.ReplacesID).Scan(&status); err != nil {
		if err == pgx.ErrNoRows {
			return fmt.Errorf("certificate successor %s replaces missing predecessor %s", c.ID, *c.ReplacesID)
		}
		return err
	}
	if status == "revoked" {
		return nil
	}
	return fmt.Errorf("certificate successor %s did not supersede predecessor %s in status %q", c.ID, *c.ReplacesID, status)
}

// retireUnusedCertificatesTx supersedes the certificates that the recording names as
// signed for a host and never installed. It touches only this tenant's certificates
// that are still active, so a revoked one stays revoked and a certificate that is
// already superseded keeps its renewal time.
func retireUnusedCertificatesTx(ctx context.Context, tx pgx.Tx, c Certificate) error {
	if len(c.RetiresIDs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx,
		`UPDATE certificates
		    SET status = 'superseded', renewed_at = $3
		  WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND id <> $4 AND status = 'active'`,
		c.TenantID, c.RetiresIDs, c.CreatedAt, c.ID)
	return err
}

// ApplyCertificateCustodyAttestedTx projects a verified agent receipt onto the
// one certificate it names. Existing non-empty values are immutable: replaying
// the same fact converges, while a different second claim fails closed.
func (s *Store) ApplyCertificateCustodyAttestedTx(ctx context.Context, tx pgx.Tx, tenantID,
	fingerprint string, record custody.Record) error {
	tag, err := tx.Exec(ctx,
		`UPDATE certificates
		    SET key_origin = $3, key_storage = $4, key_exportable = $5, key_generated_by = $6,
		        key_origin_derivation = '', key_origin_proof_event_id = ''
		  WHERE tenant_id = $1 AND fingerprint = $2
		    AND (key_origin IN ('', $3) OR key_origin_derivation <> '')
		    AND key_storage IN ('', $4)
		    AND key_exportable IN ('', $5)
		    AND key_generated_by IN ('', $6)`,
		tenantID, fingerprint, string(record.Origin), string(record.Storage),
		string(record.Exportable), record.GeneratedBy)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM certificates WHERE tenant_id = $1 AND fingerprint = $2)`,
		tenantID, fingerprint).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return pgx.ErrNoRows
	}
	return fmt.Errorf("store: certificate custody attestation conflicts with retained custody")
}

// SetCertificateRevokedTx projects a certificate.revoked event: it marks the
// inventoried certificate revoked (status, reason, timestamp) on the caller's
// transaction, the same way an identity transition status change is projected.
// Because the status change is driven by the projector (the sole read-model
// writer, AN-2) rather than a direct UPDATE, it is reconstructed from the log on
// a Rebuild() instead of being lost. Keyed by fingerprint so a replay is
// deterministic and idempotent.
//
// A keyCompromise revocation also records the certificate's subject key, so
// issuance can refuse that key with one indexed lookup (B11-8 follow-up).
func (s *Store) SetCertificateRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint, reason string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE certificates
		    SET status = 'revoked', revoked_at = $3, revocation_reason = $4
		  WHERE tenant_id = $1 AND fingerprint = $2`,
		tenantID, fingerprint, at, reason)
	if err != nil || reason != string(crypto.RevocationReasonKeyCompromise) {
		return err
	}
	return s.recordCompromisedSubjectKeyTx(ctx, tx, tenantID, fingerprint, at)
}

// SetCertificateSupersededTx projects a certificate.superseded event: it retires
// the inventoried certificate (status superseded, renewed_at stamped) on the
// caller's transaction (CORRECT-002). Like SetCertificateRevokedTx, the status
// change runs through the projector — the sole read-model writer (AN-2) — so it is
// reconstructed from the log on a Rebuild() instead of being a lost direct write.
// A revoked certificate is NOT downgraded to superseded: revocation is terminal,
// so the guard keeps a revoke that raced a renewal authoritative. Keyed by
// fingerprint so a replay is deterministic and idempotent.
func (s *Store) SetCertificateSupersededTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE certificates
		    SET status = 'superseded', renewed_at = $3
		  WHERE tenant_id = $1 AND fingerprint = $2 AND status <> 'revoked'`,
		tenantID, fingerprint, at)
	return err
}

// GetCertificateByFingerprint loads the inventoried certificate with the given
// fingerprint in its tenant context. The served ingest command uses it to return
// the canonical row after recording (the row's id is stable across re-ingest).
func (s *Store) GetCertificateByFingerprint(ctx context.Context, tenantID, fingerprint string) (Certificate, error) {
	var c Certificate
	err := s.tenantQueryRow(ctx, tenantID,
		`SELECT `+certificateColumns+`
			   FROM certificates WHERE tenant_id = $1 AND fingerprint = $2`, []any{tenantID, fingerprint},
		func(row pgx.Row) error {
			return scanCertificate(row, &c)
		})
	return c, err
}

// IdentityTransition is one applied lifecycle change, as projected into the
// identity_transitions read model. Seq is the appending event's stream sequence
// (monotonic within a tenant), giving the deterministic order a replay
// reproduces.
type IdentityTransition struct {
	IdentityID     string
	Seq            uint64
	FromState      string
	ToState        string
	EventType      string
	Reason         string
	OccurredAt     time.Time
	IdempotencyKey string
	SubjectCSRPEM  string // Public request retained for exact result/custody correlation.
}

// AppendIdentityTransitionTx projects a lifecycle transition event into the
// identity_transitions read model on the caller's transaction (SPINE-001), so an
// identity's History/State is a single tenant-scoped, indexed read rather than a
// full cross-tenant log replay. Keyed by (tenant_id, identity_id, seq), so
// replaying the same event is idempotent and a Rebuild reproduces the row exactly
// (occurred_at comes from the event's own time, not now()). It is tenant-scoped
// (AN-1); the projector is the sole writer (AN-2).
func (s *Store) AppendIdentityTransitionTx(ctx context.Context, tx pgx.Tx, tenantID string, t IdentityTransition) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO identity_transitions
		        (tenant_id, identity_id, seq, from_state, to_state, event_type, reason, occurred_at, idempotency_key, subject_csr_pem)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		 ON CONFLICT (tenant_id, identity_id, seq) DO UPDATE
		    SET from_state = EXCLUDED.from_state, to_state = EXCLUDED.to_state,
		        event_type = EXCLUDED.event_type, reason = EXCLUDED.reason,
		        occurred_at = EXCLUDED.occurred_at, idempotency_key = EXCLUDED.idempotency_key,
		        subject_csr_pem = EXCLUDED.subject_csr_pem`,
		tenantID, t.IdentityID, int64(t.Seq), t.FromState, t.ToState, t.EventType, t.Reason, t.OccurredAt, strings.TrimSpace(t.IdempotencyKey), strings.TrimSpace(t.SubjectCSRPEM)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return err
}

// ApplyProfileVersionTx projects a profile.created/profile.updated v2 event into
// certificate_profiles. A new active profile version deactivates all earlier active
// versions for the same tenant/name in the same transaction, then upserts the carried
// version row. Replaying the log in order reproduces the active version exactly.
func (s *Store) ApplyProfileVersionTx(ctx context.Context, tx pgx.Tx, r ProfileRecord) error {
	// Serialize every version apply of one profile name: the deactivate + upsert
	// pair below must not interleave with a concurrent identical apply, and the
	// (tenant_id, name, version) arbiter does not cover the id or the active-name
	// unique indexes (DP2-043/DP2-046 family).
	if err := lockUpsertArbiterTx(ctx, tx, "certificate_profiles", r.TenantID, r.Name); err != nil {
		return err
	}
	if r.Active {
		if _, err := tx.Exec(ctx,
			`UPDATE certificate_profiles
			    SET active = false
			  WHERE tenant_id = $1 AND name = $2 AND active AND version <> $3`,
			r.TenantID, r.Name, r.Version); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO certificate_profiles
		        (id, tenant_id, name, version, spec, active, created_by, created_at)
		 VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
		 ON CONFLICT (tenant_id, name, version) DO UPDATE
		    SET id = EXCLUDED.id,
		        spec = EXCLUDED.spec,
		        active = EXCLUDED.active,
		        created_by = EXCLUDED.created_by,
		        created_at = EXCLUDED.created_at`,
		r.ID, r.TenantID, r.Name, r.Version, jsonbOrEmpty(r.Spec), r.Active, r.CreatedBy, r.CreatedAt)
	return err
}

// ListIdentityTransitions returns an identity's lifecycle transitions in order,
// read from the identity_transitions projection in its tenant context
// (RLS-enforced, AN-1). The work is bounded by this identity's transition count
// and never scans another tenant's rows (SPINE-001). The caller supplies the
// WithTenant transaction so the read shares the tenant scope.
func (s *Store) ListIdentityTransitions(ctx context.Context, tx pgx.Tx, tenantID, identityID string) ([]IdentityTransition, error) {
	rows, err := tx.Query(ctx, identityTransitionsSQL, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityTransitions(rows, identityID)
}

// IdentityTransitionsRead is the question that IdentityTransitions asks (WithUpcomingReads).
func IdentityTransitionsRead(tenantID, identityID string) TenantRead {
	return TenantRead{sql: identityTransitionsSQL, args: []any{tenantID, identityID}}
}

// IdentityTransitions is ListIdentityTransitions in a read-only tenant
// transaction of its own, sent as one round trip.
func (s *Store) IdentityTransitions(ctx context.Context, tenantID, identityID string) ([]IdentityTransition, error) {
	var out []IdentityTransition
	err := s.tenantQuery(ctx, tenantID, identityTransitionsSQL, []any{tenantID, identityID}, func(rows pgx.Rows) error {
		var err error
		out, err = scanIdentityTransitions(rows, identityID)
		return err
	})
	return out, err
}

// identityTransitionsSQL reads an identity's ($2) transitions in a tenant ($1),
// in order.
const identityTransitionsSQL = `SELECT seq, from_state, to_state, event_type, reason, occurred_at
		   FROM identity_transitions
		  WHERE tenant_id = $1 AND identity_id = $2
		  ORDER BY seq`

func scanIdentityTransitions(rows pgx.Rows, identityID string) ([]IdentityTransition, error) {
	var out []IdentityTransition
	for rows.Next() {
		t := IdentityTransition{IdentityID: identityID}
		var seq int64
		if err := rows.Scan(&seq, &t.FromState, &t.ToState, &t.EventType, &t.Reason, &t.OccurredAt); err != nil {
			return nil, err
		}
		t.Seq = uint64(seq) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ReadModelTables are the PostgreSQL tables that are pure projections of the
// event log (AN-2): they are truncated and re-derived from the log on Rebuild, so
// they never need a separate backup. Any new table that is an event-sourced
// read model joins this list (and is therefore covered by the log backup); a
// table that holds independent state instead joins the PostgreSQL backup set. The
// backup-set manifest test (internal/backup) enforces that every persistent table
// is classified one way or the other, so a new store cannot silently fall out of
// the disaster-recovery plan (SF.4).
var ReadModelTables = []string{"owners", "ownership_assignments", "ownership_role_answers", "issuers", "identities", "ownership_readiness_exceptions", "certificates", "acme_upstream_ari", "certificate_metadata_watermarks", "certificate_metadata_receipts", "crypto_assets", "pqc_migration_campaigns", "pqc_migration_campaign_findings", "pqc_pilots", "pqc_pilot_waves", "agents", "agent_certificate_bindings", "agent_lifecycle_receipts", "agent_cert_revocations", "agent_role_grants", "kmip_clients", "provider_access_policy", "provider_access_requests", "provider_access_consents", "tenant_control_plane_keygen", "tenant_personal_keys", "tenant_acme_caa_policy", "tenant_single_operator", "install_state", "setup_secrets", "local_credentials", "local_passkey_accounts", "local_passkeys", "local_passkey_revocations", "administrator_invitations", "tenant_setup_preferences", "tenant_local_signin_policy", "tenant_provider_permissions", "tenant_provider_work_changes", "kubernetes_controller_posture", "kubernetes_cluster_controllers", "kubernetes_trust_rollouts", "kubernetes_trust_rollout_clusters", "ssh_trust_fleet_rollouts", "ssh_trust_fleet_hosts", "audit_anchors", "tsa_certificates", "external_observers", "external_observations", "spiffe_upstream_jwt_keys", "ca_upstream_standing_approvals", "tenant_custom_roles", "archive_legal_holds", "endpoint_recovery_checks", "installation_checks", "scanned_certificate_chains", "certificate_scts", "certificate_der_recoveries", "ca_rollover_drafts", "kubernetes_certificate_provenance", "tenants", "tenant_key_domains", "transit_key_facts", "identity_transitions", "compromised_subject_keys", "certificate_profiles", "acme_dns01_provider_configs", "acme_upstream_authorizations", "endpoint_verifications", "revocation_endpoint_health", "migration_runs", "mdm_scep_policies", "workload_attester_trust_sources", "secret_sync_workload_identity_sources", "projection_applied_event_receipts", "tenant_members", "sso_people", "ca_authorities", "ca_key_ceremonies", "ca_ceremony_approvals", "ca_cross_sign_receipts", "ca_offline_rekey_receipts", "breakglass_issue_receipts", "breakglass_authority_receipts", "ca_issued_certs", "ca_crls", "ca_crl_parts", "ca_ocsp_responders", "discovery_segments", "discovery_sources", "discovery_schedules", "discovery_runs", "discovery_findings", "discovery_coverage", "adcs_template_posture", "adcs_enrollment_service_posture", "notification_channels", "notification_routing_policies", "notification_reads", "notification_responses", "expiry_interim_responders", "notification_threshold_deliveries", "notification_test_operations", "notification_delivery_receipts", "connector_delivery_receipts", "lifecycle_rotation_runs", "outbox_reconciliation_conflicts", "incident_executions", "incident_fleet_reissuance_runs", "remediation_playbook_runs", "pam_sessions", "pam_targets", "pam_ssh_activations", "pam_session_approval_links", "compliance_report_schedules", "compliance_report_runs", "secret_rotation_schedules", "dynamic_secret_operations", "dynamic_secret_leases", "secret_sync_jobs", "managed_key_operations", "managed_keys", "code_signing_operations", "privacy_subject_erasures", "privacy_retention_runs", "privacy_archive_erasure_attestations", "nhi_access_review_campaigns", "nhi_access_review_items", "access_change_requests", "access_change_request_decisions", "machine_sessions", "machine_auth_method_overrides",
	// I2/AUD-46. Conflicts, the bounded CI inventory, and every schedule
	// checkpoint/failure are projections of ownership/CMDB events. A rebuild
	// therefore resumes the same page instead of manufacturing a new run.
	"owner_ownership_conflicts", "cmdb_ci_inventory", "cmdb_reconcile_schedules",
	// I3: projected from issuance.request.opened / .decided.
	"issuance_requests",
	// I5: projected from mdm.device.correlated / mdm.poll.configured. A
	// rebuild loses the poll's last_run_at/last_error (scheduler observations),
	// costing one extra poll within a minute — same trade as the CMDB schedule.
	"mdm_device_correlations", "mdm_poll_schedules",
	// I3: projected from ticket.intake.configured, same trade again.
	"ticket_intake_schedules",
	// A5: projected from agent.upgrade.campaign.* / agent.upgrade.ring.dispatched.
	"agent_upgrade_campaigns", "agent_upgrade_dispatches",
	// B6: projected from edge.segment.policy_set / edge.delegation.* /
	// edge.issuance.reconciled.
	"edge_segment_policies", "edge_delegations", "edge_issuances",
	// F4: projected from adcs.ca_database.ingested.
	"adcs_ca_databases",
	// A163: projected from rogue.certificate.revocation_requested /
	// rogue.certificate.revoked_at_issuer.
	"rogue_certificate_revocations",
	// G2: projected from dynsecret.lease.access_observed.
	"dynamic_secret_lease_access",
	// M1: projected from credential.used, credential.usage_gap and
	// secrets.session.started.
	"credential_usage", "credential_usage_sources", "credential_usage_gaps",
	// M1's hourly usage windows, projected from credential.used.
	"credential_usage_windows",
	// P6: projected from discovery.finding.secret_moved and
	// discovery.finding.secret_consumer_read.
	"discovery_finding_secret_moves",
	// A235: projected from the secret.project.* events.
	"secret_projects", "secret_project_environments", "secret_project_members", "secret_project_removed_writers",
	// A237: projected from the secret.scoped_sync.* events.
	"secret_scoped_syncs", "secret_scoped_sync_keys", "secret_scoped_sync_deletes",
	// A238: projected from secret.delivery.reported.
	"secret_deliveries",
	// A243: projected from the secret.migration.* events.
	"secret_migrations", "secret_migration_objects", "secret_migration_consumer_reads",
	// A247: projected from the rehearsal.* events.
	"rehearsal_scenarios", "rehearsal_runs",
	// A251: projected from the access.bundle.* events.
	"access_bundles", "access_bundle_grants", "access_bundle_runs", "access_bundle_activity", "access_bundle_standing_approvals",
	"switching_imports", "switching_import_rows", "switching_waves", "switching_wave_rows", "issuer_moves", "itsm_tickets", "broker_agents", "workload_identities",
	"application_catalog_reviews",
	"cbom_tls_coverage",
	"ca_account_order_observations",
	// MSP-2: projected from the provider.billing_sync.* events.
	"provider_billing_sync_pushes",
	// A245-L1: projected from ssh.cert.revoked.
	"ssh_certificate_revocations",
	// A245-L2: projected from connector.listener_sessions.observed.
	"listener_session_observations",
	// MSP-3: projected from the provider.psa_ticket.* events.
	"provider_psa_tickets",
	// MSP-9: projected from the provider.rmm_device.* events.
	"provider_rmm_devices",
	// MSP-14: projected from provider.doc_record.recorded.
	"provider_doc_records",
	// N1: projected from adcs.request.decision_queued and adcs.request.decided.
	"adcs_request_decisions",
	// N1-L1: projected from certificate.external_issue_held and
	// certificate.external_issue_resumed.
	"external_ca_held_issues",
	// Projected from the external_ca.* events: what each external CA answered.
	"external_ca_order_notes",
	"external_ca_checks",
	// N1-L2: projected from adcs.ca_database.ingested.
	"adcs_ca_pending_requests",
	// N9: projected from mdm.device.check_in_queued and mdm.device.checked_in.
	"mdm_device_check_ins",
	// N9-L2: projected from mdm.device.check_in_wave_queued.
	"mdm_check_in_waves",
	// P9-L1: projected from codesign.certificate_attached.
	"code_signing_key_certificates", "code_signing_key_states", "code_signing_keys", "host_file_changes",
	// Projected from revocations for compromise and from incident.declared.
	"compromise_incidents", "compromise_incident_covers",
	// Projected from breakglass.offline.recorded.
	"breakglass_offline_receipts",
	// Projected from the member and custom role events.
	"tenant_removed_deciders",
	"code_signing_transparency_entries",
	// P12: projected from edge.factory_batch.created, edge.factory_birth.recorded
	// and edge.factory_device.enrolled.
	"factory_batches", "factory_birth_certificates",
	// P13: projected from incident.execution.closed.
	"incident_closures",
	// Projected from tenant.sign_in_checks.set.
	"tenant_sign_in_checks",
	// Projected from the ordered_rollout events. The sealed copies of keys are no
	// projection: they are working data that is deleted.
	"ordered_rollouts", "ordered_rollout_runs", "ordered_rollout_units", "ordered_rollout_key_copies",
	// A255: projected from pam.session.recording_chunk_stored and
	// pam.session.recording_sealed.
	"pam_session_recordings", "pam_session_recording_chunks",
	// Projected from pam.session.recording_hold_added and _removed.
	"pam_recording_holds",
	// A258: projected from pam.account.health_checked, pam.template.*,
	// pam.emergency.responders_set, pam.emergency.opened and
	// pam.emergency.reviewed.
	"pam_account_health", "pam_account_health_checks", "pam_access_templates", "pam_emergency_responders", "pam_emergency_grants",
	// A274: projected from pam.signin.collected and pam.signin.records_purged.
	"pam_signin_records",
	"pam_account_flags",
	// A278: projected from pam.gateway_pool.saved and pam.gateway_pool.deleted.
	"pam_gateway_pools",
	// N5-L3: projected from workload.jwt_key.rotated.
	"workload_jwt_keys",
	// A260: projected from pam.discovery.source_saved,
	// pam.discovery.source_deleted, pam.discovery.run_completed,
	// pam.discovery.imported and pam.discovery.dismissed.
	"pam_discovery_sources", "pam_discovery_runs", "pam_discovery_run_changes", "pam_discovered_accounts",
	"pam_imported_accounts",
	// A261: projected from pam.checkout.revealed and pam.checkout.ended.
	"pam_checkouts",
	// A261 part 3: projected from pam.folder.saved and pam.folder.deleted.
	"pam_folders",
	"service_account_hosts", "service_account_host_scans", "windows_local_account_scans", "windows_local_account_rotations",
	"service_account_rotations", "service_account_rotation_steps",
	"service_account_rotation_manifests", "service_account_rotation_manifest_pages", "service_account_rotation_manifest_hosts", "service_account_rotation_manifest_entries",
	"pam_auto_approval_rules",
	"cloud_machine_changes",
	"pam_command_actions",
	// N2: projected from certificate.key_vault_disable_requested and
	// certificate.key_vault_disabled.
	"certificate_key_vault_disables",
	// I4: projected from enrollment.diagnostic.observed. Counts and retention
	// rebuild from the immutable observation stream.
	"enrollment_diagnostic_observations", "enrollment_diagnostics",
	// AUD-77: projected from the immutable operation-approval event family. The
	// legacy issuance_approval_* tables remain independent PostgreSQL history
	// because old rows have no reconstructible request ID or intent digest.
	"operation_approval_requests", "operation_approval_decisions",
	// OPP-R09: parked profile create/edit approvals rebuild from the
	// profile.edit_approval.* family and the profile version event that closes them.
	"profile_edit_approvals",
	// AUD-52: standing collector configuration and exact immutable delivery
	// receipts rebuild from the audit.feed.* event family.
	"audit_feed_destinations", "audit_feed_deliveries",
	// N8: projected from the slack.app.*, slack.user.linked and
	// slack.approval.* events.
	"slack_installs", "slack_user_links", "slack_approval_messages",
	// Decoy metadata and one-way bearer hashes rebuild from honeytoken events;
	// N4's read trail files from honeytoken.aws.trail_object_scanned.
	"honey_tokens", "aws_honey_scans", "aws_honey_uses", "aws_honey_trail_objects",
	// Q6-L1: projected from honeytoken.triggered events that name a reader.
	"honey_token_readers"}

// TruncateReadModel empties the event-sourced read model so it can be rebuilt
// from the log (AN-2). It is a system operation. It covers exactly
// ReadModelTables — the tables this platform projects from events today; other
// read models with independent rebuild paths are kept out of this list until they
// become event-sourced.
func (s *Store) TruncateReadModel(ctx context.Context) error {
	if err := s.AssertNoPrivacySubjectErasurePreparations(ctx); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx,
		`TRUNCATE `+strings.Join(ReadModelTables, ", ")+` CASCADE`)
	return err
}

// RebuildReadModelTx runs an atomic read-model rebuild (RESIL-003): in ONE
// transaction it truncates ReadModelTables, then calls apply to re-derive every row
// from the event log. Either the whole rebuild commits or it rolls back — a crash
// or error mid-replay leaves the prior read model fully intact rather than a
// truncated/partial inventory the API might answer queries from.
//
// It runs as the connecting (owner) role, which bypasses row-level security, because
// (a) TRUNCATE needs owner privilege and (b) a rebuild re-derives EVERY tenant's
// rows in one pass — a deliberate cross-tenant system operation, like the projection
// workers and the backup/restore path. AN-1 is preserved because every projection
// write carries its tenant_id explicitly in the SQL (the read-model sinks filter/
// insert on tenant_id), so RLS bypass here does not let a row land under the wrong
// tenant. The session's trstctl.tenant_id GUC is set per event by the caller via
// SetTenantGUCTx so any tenant-scoped logic still sees the right tenant.
func (s *Store) RebuildReadModelTx(ctx context.Context, apply func(tx pgx.Tx) error) error {
	return s.rebuildReadModelTx(ctx, nil, func(_ context.Context, tx pgx.Tx) error { return apply(tx) }, false)
}

// RebuildReadModelWithPreflightTx authenticates retained pair evidence while
// the old model still exists, then truncates and replays in that SAME owner
// transaction. Global session admission A must already be held by the caller;
// its distinct transaction lock B spans preflight through final commit.
func (s *Store) RebuildReadModelWithPreflightTx(
	ctx context.Context, preflight, apply func(pgx.Tx) error,
) error {
	if preflight == nil || apply == nil {
		return ErrKeyStateAdmissionUnavailable
	}
	return s.rebuildReadModelTx(ctx,
		func(_ context.Context, tx pgx.Tx) error { return preflight(tx) },
		func(_ context.Context, tx pgx.Tx) error { return apply(tx) }, true)
}

// RebuildReadModelWithKeyStateContextTx gives only this admitted, atomic
// rebuild transaction a replay capability for its own key-state snapshots.
// Ordinary direct store/projector callers cannot construct that capability.
func (s *Store) RebuildReadModelWithKeyStateContextTx(
	ctx context.Context,
	preflight, apply func(context.Context, pgx.Tx) error,
) error {
	if apply == nil {
		return ErrKeyStateAdmissionUnavailable
	}
	return s.rebuildReadModelTx(ctx, preflight, apply, true)
}

func (s *Store) rebuildReadModelTx(
	ctx context.Context, preflight, apply func(context.Context, pgx.Tx) error, requireKeyStateAdmission bool,
) error {
	return s.WithRestoreRebuildAdmission(ctx, func(admitted context.Context) error {
		return s.rebuildReadModelTxAdmitted(admitted, preflight, apply, requireKeyStateAdmission)
	})
}

func (s *Store) rebuildReadModelTxAdmitted(
	ctx context.Context, preflight, apply func(context.Context, pgx.Tx) error, requireKeyStateAdmission bool,
) error {
	if err := s.AssertNoPrivacySubjectErasurePreparations(ctx); err != nil {
		return err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rebuildCtx := ctx
	if requireKeyStateAdmission {
		if err := s.LockGlobalKeyStateCommitTx(ctx, tx, KeyStateShared); err != nil {
			return err
		}
		rebuildCtx, err = s.keyStateReplayContext(ctx, tx)
		if err != nil {
			return err
		}
	}
	// DR rebuilds legitimately exceed the bounded statement deadline
	// (OPS-TIMEOUTS-001): widen it for THIS transaction only.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
		return fmt.Errorf("store: widen rebuild statement deadline: %w", err)
	}
	if preflight != nil {
		if err := preflight(rebuildCtx, tx); err != nil {
			return err
		}
	}
	if err := preserveIndependentAttestationsTx(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `TRUNCATE `+strings.Join(ReadModelTables, ", ")+` CASCADE`); err != nil {
		return err
	}
	if err := apply(rebuildCtx, tx); err != nil {
		return err
	}
	if err := restoreIndependentAttestationsTx(ctx, tx); err != nil {
		return err
	}
	if err := s.AssertGlobalKeyStateAdmissionAlive(rebuildCtx); err != nil {
		return err
	}
	return tx.Commit(rebuildCtx)
}

// RestoreReadModelTx runs apply inside ONE owner-role transaction, for the atomic
// snapshot-restore boot path (SPINE-007): apply both rehydrates the read model from
// the latest snapshots (RestoreSnapshotsTx, which TRUNCATEs and reloads) AND replays
// the tail after the covered offset, so the whole restore-then-catch-up commits or
// rolls back as a unit. A crash mid-restore leaves the prior read model intact rather
// than a half-loaded inventory the API might answer from. It runs as the connecting
// (owner) role like RebuildReadModelTx — it must TRUNCATE and write every tenant —
// and apply carries tenant_id explicitly on every write, so AN-1 holds with RLS
// bypassed for this trusted system operation.
func (s *Store) RestoreReadModelTx(ctx context.Context, apply func(tx pgx.Tx) error) error {
	if apply == nil {
		return ErrKeyStateAdmissionUnavailable
	}
	return s.RestoreReadModelWithKeyStateContextTx(ctx,
		func(_ context.Context, tx pgx.Tx) error { return apply(tx) })
}

// RestoreReadModelWithKeyStateContextTx keeps the distinct transaction half B
// through snapshot replacement and tail replay. Its callback receives a
// transaction-bound replay context; a caller holding an outer A grant borrows
// that grant, while a direct caller acquires A before opening the transaction.
func (s *Store) RestoreReadModelWithKeyStateContextTx(
	ctx context.Context, apply func(context.Context, pgx.Tx) error,
) error {
	if apply == nil {
		return ErrKeyStateAdmissionUnavailable
	}
	return s.WithRestoreSnapshotAdmission(ctx, func(restored context.Context) error {
		return s.WithGlobalKeyStateAdmission(restored, KeyStateShared, func(admitted context.Context) error {
			if err := s.AssertNoPrivacySubjectErasurePreparations(admitted); err != nil {
				return err
			}
			tx, err := s.begin(admitted)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(admitted) }()
			if err := s.LockGlobalKeyStateCommitTx(admitted, tx, KeyStateShared); err != nil {
				return err
			}
			replayCtx, err := s.keyStateReplayContext(admitted, tx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(replayCtx, "SET LOCAL statement_timeout = 0"); err != nil {
				return fmt.Errorf("store: widen restore statement deadline: %w", err)
			}
			if err := apply(replayCtx, tx); err != nil {
				return err
			}
			if err := s.AssertGlobalKeyStateAdmissionAlive(replayCtx); err != nil {
				return err
			}
			return tx.Commit(replayCtx)
		})
	})
}

// SetTenantGUCTx sets the trstctl.tenant_id session variable on tx (LOCAL to the
// transaction) so tenant-scoped projection logic sees the right tenant during an
// atomic rebuild (RESIL-003). Unlike WithTenant it does NOT switch to the RLS role:
// the atomic rebuild runs as the owner (it must TRUNCATE and write every tenant), so
// only the GUC is set.
func (s *Store) SetTenantGUCTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, "SELECT set_config('trstctl.tenant_id', $1, true)", tenantID)
	return err
}

// UpsertTenantTx applies retained registration history on the caller's
// transaction. Rebuild deliberately preserves the legacy upsert semantics:
// older logs may contain multiple live tenant.registered rename events.
func (s *Store) UpsertTenantTx(ctx context.Context, tx pgx.Tx, t Tenant) error {
	if t.TenantID == "" {
		return fmt.Errorf("store: tenant registration requires a tenant id")
	}
	var createdAt *time.Time
	if !t.CreatedAt.IsZero() {
		createdAt = &t.CreatedAt
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO tenants (tenant_id, name, event_seq, created_at, managed_offering, provider_tenant_id)
		 VALUES ($1, $2, $3, COALESCE($4::timestamptz, CURRENT_TIMESTAMP), $5, NULLIF($6, '')::uuid)
		 ON CONFLICT (tenant_id) DO UPDATE SET name = EXCLUDED.name, event_seq = EXCLUDED.event_seq,
		   managed_offering = EXCLUDED.managed_offering, provider_tenant_id = EXCLUDED.provider_tenant_id`,
		t.TenantID, t.Name, int64(t.EventSeq), createdAt, t.Managed, t.ProviderTenantID) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return err
}

// RegisterTenantTx is the live command-side CAS. Unlike rebuild compatibility,
// a new registration may insert an absent UUID or replay the exact same retained
// event; it may never rename or replace a live registration.
func (s *Store) RegisterTenantTx(ctx context.Context, tx pgx.Tx, t Tenant) error {
	if t.TenantID == "" {
		return fmt.Errorf("store: tenant registration requires a tenant id")
	}
	if err := lockTenantLifecycleExclusiveTx(ctx, tx, t.TenantID); err != nil {
		return err
	}
	eventSequence := int64(t.EventSeq) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	var createdAt *time.Time
	if !t.CreatedAt.IsZero() {
		createdAt = &t.CreatedAt
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO tenants (tenant_id, name, event_seq, created_at, managed_offering, provider_tenant_id)
		 VALUES ($1, $2, $3, COALESCE($4::timestamptz, CURRENT_TIMESTAMP), $5, NULLIF($6, '')::uuid)
		 ON CONFLICT (tenant_id) DO NOTHING`,
		t.TenantID, t.Name, eventSequence, createdAt, t.Managed, t.ProviderTenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exact bool
	if err := tx.QueryRow(ctx, `
		SELECT name = $2 AND event_seq = $3
		  FROM tenants
		 WHERE tenant_id = $1
		 FOR UPDATE`, t.TenantID, t.Name, eventSequence).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return fmt.Errorf("%w: %s", ErrTenantRegistrationConflict, t.TenantID)
	}
	return nil
}

// DeleteTenantReadModelTx deletes one tenant's rows from the event-sourced read
// model (ReadModelTables) on the caller's transaction, for the atomic-rebuild replay
// of a tenant.offboarded event (RESIL-003): within a rebuild, a deleted tenant must
// not be resurrected, and the rebuild owns exactly these tables. Each DELETE carries
// tenant_id explicitly (AN-1). It does NOT touch independent tenant tables (those are
// not rebuilt from the log); the live OffboardTenant path handles the full erase.
//
// The table set is DERIVED from ReadModelTables by readModelDeleteOrder (RMODEL-001)
// rather than re-typed here: a second hand-maintained literal had drifted seven
// tables behind ReadModelTables — including tenant_members — so a rebuild resurrected
// those rows for an offboarded tenant. Children are deleted before the parents they
// reference and the tenants row last, so a foreign key never blocks the erase.
func (s *Store) DeleteTenantReadModelTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if tenantID == "" {
		return fmt.Errorf("store: DeleteTenantReadModelTx requires a tenant id (AN-1)")
	}
	ordered, err := readModelDeleteOrder()
	if err != nil {
		return err
	}
	for _, table := range ordered {
		if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE tenant_id = $1", tenantID); err != nil {
			return fmt.Errorf("store: delete read-model %s for tenant: %w", table, err)
		}
	}
	return nil
}
