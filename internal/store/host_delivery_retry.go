// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// HostDeliveryRetry binds the review to one signed attempt. It carries no
// routing choices, signing request, job sequence number or private material.
type HostDeliveryRetry struct {
	IdentityID     string `json:"identity_id"`
	TargetID       string `json:"target_id"`
	TargetRevision string `json:"target_revision"`
	Fingerprint    string `json:"fingerprint"`
	Attempt        int    `json:"attempt"`
}

var ErrHostRetryChanged = errors.New("the failed attempt is no longer eligible for a retry on this host. Refresh the receipt and check the current destination, certificate and rollback history")

// The delivery and the TLS observation are separate facts. Require both,
// including the detached signature admitted for that exact attempt. Either
// receipt can start review. Never choose a certificate by owner or DNS name.
// The original host renewal payload is immutable: its digest protects the
// agent's encrypted pending key. Changing even one field breaks that binding.
const hostRetryEvidenceSQL = `
 SELECT r.identity_id::text, t.id::text, t.revision_id, r.fingerprint, r.attempts,
        o.id, o.status, c.issuance_idempotency_key, signed.statement
 FROM connector_delivery_receipts r
 JOIN outbox o ON o.tenant_id=r.tenant_id AND o.id=r.outbox_id
      AND o.destination='endpoint.renew' AND o.required_agent_role IN ('host','host_led')
      AND o.idempotency_key=r.idempotency_key AND o.agent_recalled_at IS NULL
 JOIN connector_delivery_receipts v ON v.tenant_id=r.tenant_id
      AND v.idempotency_key=r.idempotency_key||':verified' AND v.status='verify_failed'
      AND v.destination=r.destination AND v.bound_target_id=r.bound_target_id
      AND v.identity_id=r.identity_id AND v.attempts=r.attempts AND v.fingerprint=r.fingerprint
 JOIN identities i ON i.tenant_id=r.tenant_id AND i.id=r.identity_id
 JOIN deployment_targets t ON t.tenant_id=r.tenant_id AND t.id=r.bound_target_id
      AND t.enabled AND t.type=r.connector AND t.config->>'executor'='agent'
      AND t.config->>'required_agent_id'=o.required_agent_id::text
 JOIN agents a ON a.tenant_id=r.tenant_id AND a.id=o.required_agent_id
      AND a.offboarded_at IS NULL AND 'host'=ANY(a.roles)
 JOIN agent_job_receipts signed ON signed.tenant_id=r.tenant_id AND signed.job_id=o.id
      AND signed.attempt=r.attempts AND signed.agent=a.name AND signed.kind=o.destination
      AND signed.state='verified' AND signed.outcome='verify_failed' AND signed.signature<>''
 JOIN certificates c ON c.tenant_id=r.tenant_id AND c.fingerprint=r.fingerprint
      AND c.key_generated_by=a.name AND c.key_origin IN ('host_agent','device')
      AND c.status='active' AND c.revoked_at IS NULL AND c.not_before<=now() AND c.not_after>now()
 CROSS JOIN LATERAL (SELECT CASE WHEN o.destination='endpoint.renew'
                  THEN convert_from(o.payload,'UTF8')::jsonb END AS intent) j
 WHERE r.tenant_id=$1 AND (r.id=$2 OR v.id=$2)
   AND r.destination='connector.deploy' AND r.status='delivered'
   AND r.reason='agent_delivered_verification_failed'
   AND ((o.status='delivered' AND o.claim_completed_at IS NOT NULL AND o.delivered_at IS NOT NULL
          AND o.claim_attempts>=r.attempts AND o.claimed_by_agent_id=o.required_agent_id)
     OR (o.status='failed' AND o.claim_attempts>=r.attempts)
     OR (o.status='pending' AND o.claim_completed_at IS NULL AND o.delivered_at IS NULL
          AND o.claim_attempts>=r.attempts))
   AND i.attributes->>'deployment_target_id'=t.id::text
   AND NOT COALESCE(i.attributes->'renewal_paused' ? t.id::text, false)
   AND COALESCE(i.attributes->>'remediation_rotate_run_id','')=''
   AND j.intent->>'identity_id'=i.id::text AND j.intent->>'target_id'=t.id::text
   AND j.intent->>'target_revision'=t.revision_id AND j.intent->>'connector'=t.type
   AND j.intent->'target_config'=t.config AND j.intent->>'target'=r.target
   AND j.intent->>'verify_address'<>'' AND j.intent->>'verify_server_name'<>''
   AND NOT EXISTS (SELECT 1 FROM identity_terminal_commands stop
                   WHERE stop.tenant_id=r.tenant_id AND stop.identity_id=i.id)
   AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts newer
                   WHERE newer.tenant_id=r.tenant_id AND newer.bound_target_id=t.id
                     AND newer.destination IN ('connector.deploy','connector.rollback')
                     -- An attempt that failed did not change what the host holds.
                     AND newer.status<>'failed' 
                     AND newer.latest_event_sequence>v.latest_event_sequence)
   AND NOT EXISTS (SELECT 1 FROM outbox other WHERE other.tenant_id=r.tenant_id
                   AND other.id<>o.id AND (other.id>o.id OR other.status IN ('pending','processing'))
                   AND other.required_agent_role IN ('host','host_led')
                   AND CASE WHEN other.destination IN ('connector.rollback','connector.deploy','endpoint.renew','endpoint.contain','endpoint.purge')
                     THEN convert_from(other.payload,'UTF8')::jsonb->>'target_id' END=t.id::text)
`

// Manual retry belongs only to an ordinary renewal with the identity's current issuer.
const hostRetryReviewSQL = hostRetryEvidenceSQL + `
   AND i.status IN ('issued','renewal_failed')
   AND j.intent->>'issuing_authority_source'=COALESCE(i.attributes->>'issuing_authority_source','platform')
   AND j.intent->>'issuing_authority_id'=COALESCE(i.attributes->>'issuing_authority_id','trstctl-issuing-ca')
   AND NOT (j.intent ?| ARRAY['pqc_run_id','migration_run_id','reprotect_job_id'])`

// A planned CA switch deliberately uses a different issuer. Only a resumed
// wave can authorize that retry. Compare the exact frozen renewal payload,
// including names, issuance policy and live readback route. No manual retry
// endpoint may select this path. The job row is locked by the claim.
const switchRetryClaimSQL = hostRetryEvidenceSQL + `
   AND i.status='deployed' AND o.status='pending'
   AND o.claimed_by_agent_id=o.required_agent_id
   AND j.intent->>'required_agent_id'=o.required_agent_id::text
   AND j.intent->>'predecessor_certificate_id'=c.replaces_id::text
   AND EXISTS (
     SELECT 1 FROM migration_runs mr
     CROSS JOIN LATERAL jsonb_array_elements(mr.aggregate->'waves') wave
     CROSS JOIN LATERAL jsonb_array_elements(wave->'members') member
     WHERE mr.tenant_id=r.tenant_id AND mr.id::text=j.intent->>'migration_run_id'
       AND mr.aggregate->>'id'=mr.id::text AND mr.status='running' AND mr.aggregate->>'status'=mr.status
       AND mr.aggregate->'revoke_predecessors'='true'::jsonb AND NOT (mr.aggregate ? 'incident')
       AND wave->>'id'=j.intent->>'migration_wave_id' AND wave->'started'='true'::jsonb
       AND wave->>'phase'='verifying_live' AND member->>'identity_id'=i.id::text
       AND member->>'trust_verdict'='verified' AND NOT (member ? 'successor_verdict')
       AND (member->>'attempt')::int>0
       AND COALESCE(member->'binding'->>'execution_model','host')='host'
       AND member->'binding'->>'successor_fingerprint'=c.fingerprint
       AND o.idempotency_key='migration:'||mr.id::text||':'||(wave->>'id')||':'||i.id::text||':issue_successor'
       AND j.intent - ARRAY['identity_id','migration_run_id','migration_wave_id'] = (
          SELECT jsonb_object_agg(key,value) FROM jsonb_each(member->'binding')
          WHERE key = ANY (ARRAY['issuing_authority_id','issuing_authority_source','issuance',
              'connector','target','target_id','target_revision','target_config','required_agent_id',
              'verify_address','verify_server_name','subject_common_name','subject_dns_names',
              'subject_ip_addresses','subject_email_addresses','subject_uris','predecessor_certificate_id']))
     FOR SHARE OF mr)`

type hostRetryReview struct {
	HostDeliveryRetry
	jobID  int64
	status string
}

func hostRetryReviewTx(ctx context.Context, tx pgx.Tx, tenantID, receiptID string, lock bool) (hostRetryReview, error) {
	return readHostRetryEvidenceTx(ctx, tx, tenantID, receiptID, hostRetryReviewSQL, lock)
}

func readHostRetryEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID, receiptID, query string, lock bool) (hostRetryReview, error) {
	var review hostRetryReview
	var key, statement string
	if lock {
		query += " FOR UPDATE OF o FOR SHARE OF r,v,i,t,a,c,signed"
	}
	err := tx.QueryRow(ctx, query, tenantID, receiptID).Scan(&review.IdentityID, &review.TargetID, &review.TargetRevision,
		&review.Fingerprint, &review.Attempt, &review.jobID, &review.status, &key, &statement)
	if errors.Is(err, pgx.ErrNoRows) {
		return hostRetryReview{}, ErrHostRetryChanged
	}
	if err != nil {
		return hostRetryReview{}, err
	}
	if !AgentCSRKeyMatches(tenantID, key, review.jobID, 0) ||
		!strings.Contains(statement, "\ncredential_fingerprint="+review.Fingerprint+"\n") {
		return hostRetryReview{}, ErrHostRetryChanged
	}
	return review, nil
}

func (s *Store) HostDeliveryRetryReview(ctx context.Context, tenantID, receiptID string) (*HostDeliveryRetry, bool, error) {
	var review hostRetryReview
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		review, err = hostRetryReviewTx(ctx, tx, tenantID, receiptID, false)
		return err
	})
	if errors.Is(err, ErrHostRetryChanged) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if review.status == "pending" {
		return nil, true, nil
	}
	return &review.HostDeliveryRetry, false, nil
}

// RequeueHostDeliveryTx consumes exactly the reviewed attempt. The agent sees
// the next claim generation of the original job. Never reset claim_attempts:
// without its encrypted pending key the agent must refuse to sign again.
func (s *Store) RequeueHostDeliveryTx(ctx context.Context, tx pgx.Tx, tenantID, receiptID string, expected HostDeliveryRetry) error {
	if _, _, err := s.IdentityApprovalTargetTx(ctx, tx, tenantID, expected.IdentityID, true); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrHostRetryChanged
		}
		return err
	}
	if err := s.LockTargetBindingTx(ctx, tx, tenantID, expected.TargetID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrHostRetryChanged
		}
		return err
	}
	review, err := hostRetryReviewTx(ctx, tx, tenantID, receiptID, true)
	if err != nil {
		return err
	}
	if review.status != "delivered" && review.status != "failed" || review.HostDeliveryRetry != expected {
		return ErrHostRetryChanged
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET status='pending', next_attempt_at=now(), agent_next_attempt_at=now(),
      claimed_by_agent_id=NULL, claim_expires_at=NULL, claim_completed_at=NULL, delivered_at=NULL,
      worker_id=NULL, lease_until=NULL, last_error=NULL
      WHERE tenant_id=$1 AND id=$2 AND destination='endpoint.renew' AND status IN ('delivered','failed')
        AND claim_attempts>=$3 AND agent_recalled_at IS NULL`, tenantID, review.jobID, expected.Attempt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrHostRetryChanged
	}
	return nil
}

// A target or certificate can change between operator approval and the agent
// acquiring a lease. Recheck the signed failure before releasing any work.
// An ordinary automatic retry has no earlier signed verification failure.
func admitHostDeliveryRetryTx(ctx context.Context, tx pgx.Tx, job AgentJob) (bool, error) {
	if job.Destination != "endpoint.renew" || job.ClaimAttempts < 2 {
		return true, nil
	}
	var receiptID string
	err := tx.QueryRow(ctx, `SELECT COALESCE(r.id::text,'') FROM agent_job_receipts signed
 LEFT JOIN connector_delivery_receipts r ON r.tenant_id=signed.tenant_id AND r.outbox_id=signed.job_id
 WHERE signed.tenant_id=$1 AND signed.job_id=$2 AND signed.state='verified' AND signed.outcome='verify_failed'
 ORDER BY signed.attempt DESC LIMIT 1`, job.TenantID, job.ID).Scan(&receiptID)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if receiptID != "" {
		query := hostRetryReviewSQL
		if strings.HasPrefix(job.IdempotencyKey, "migration:") {
			query = switchRetryClaimSQL
		}
		review, err := readHostRetryEvidenceTx(ctx, tx, job.TenantID, receiptID, query, false)
		if err == nil {
			return review.jobID == job.ID && review.status == "pending", nil
		}
		if !errors.Is(err, ErrHostRetryChanged) {
			return false, err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE outbox SET status='cancelled',agent_recalled_at=now(),last_error='host_retry_authority_changed',
 claimed_by_agent_id=NULL,claim_expires_at=NULL WHERE tenant_id=$1 AND id=$2 AND claim_attempts=$3 AND status='pending'`, job.TenantID, job.ID, job.ClaimAttempts)
	return false, err
}
