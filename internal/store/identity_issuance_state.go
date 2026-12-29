// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/enrollmentdiag"
)

// These read states describe fulfillment. The immutable identity.issued
// transition accepts a request and queues work. Its historical name is also
// used to replay approvals and must never serve as a signing receipt.
const (
	IdentityIssuing             = "issuing"
	IdentityIssuanceFailed      = "issuance_failed"
	IdentityIssuanceUnconfirmed = "issuance_unconfirmed"
)

// What a command keeps as its last error while it waits for a system of this
// installation. Such a wait has no attempt limit, so the reason is the only sign of it.
const (
	SignerUnavailableClass   = "signer_unavailable"
	EventLogUnavailableClass = "event_log_unavailable"
)

// BuiltInCANamesRefusedClass ends a command whose names the built-in issuing CA must not
// sign for the tenant.
const BuiltInCANamesRefusedClass = "builtin_ca_names_refused"

// SignedBeforeRestoreClass ends a request that the signer signed before a
// restore from backup undid the control plane's record of it.
const SignedBeforeRestoreClass = "signed_before_restore"

// NoRenewalCertificateClass ends a renewal that found no certificate to start from.
const NoRenewalCertificateClass = "renewal_no_certificate"

// OwnOutageClasses returns a fresh copy of the reasons to wait.
func OwnOutageClasses() []string {
	return []string{SignerUnavailableClass, EventLogUnavailableClass}
}

// WaitingClasses are the reasons that a row keeps while it is tried again: something here is
// away, or a second person has not decided yet. A look at the row in that moment would
// otherwise show work that waits for nothing.
func WaitingClasses() []string {
	return append(OwnOutageClasses(), StaticRotationClassAwaitingApproval)
}

// IdentityIssuanceState reports the signed result separately from the
// lifecycle event. FailureCode is a closed local category, never provider text.
type IdentityIssuanceState struct {
	Status      string
	FailureCode string
	// FailureDetail is, for a certificate_profile_refused failure, the sentence of
	// the profile rule that refused it; empty for every other failure.
	FailureDetail string
	// Unkeyed distinguishes a historical lifecycle edge with no matching
	// request key from an accepted operation whose outcome is still unknown.
	Unkeyed bool
}

// signingAttemptCode describes the last worker observation, independently
// of whether retries have run out. A host handoff is not a Vault response.
func signingAttemptCode(status, reason string, agent bool) string {
	if status == "failed" {
		return issuanceFailureCode(reason, agent)
	}
	if !agent && (status == "pending" || status == "processing") {
		if slices.Contains(OwnOutageClasses(), reason) {
			return reason
		}
		return enrollmentdiag.ExternalSigningClass(reason)
	}
	return ""
}

func issuanceFailureCode(reason string, agent bool) string {
	if !agent {
		if code := enrollmentdiag.ExternalSigningClass(reason); code != "" {
			return code
		}
	}
	switch reason {
	case "certificate_profile_validity_refused", "certificate_profile_refused", BuiltInCANamesRefusedClass, SignedBeforeRestoreClass, OpenAtRestoreClass, "external_ca_dns01_unconfigured",
		"external_ca_account_failed", "external_ca_order_failed", "external_ca_finalize_failed",
		"external_ca_protocol_failed", "external_ca_provider_failed", "external_ca_record_failed",
		"external_ca_result_encode_failed", "external_ca_idempotency_failed", "external_ca_result_decode_failed",
		"external_ca_observation_failed", "external_delivery_timeout", "external_delivery_canceled",
		"explicit_recovery_attempt_exhausted":
		return reason
	}
	if agent {
		return "agent_issuance_failed"
	}
	return "issuance_attempts_exhausted"
}

// NeedsIssuanceEvidence distinguishes certificate requests from other identity kinds.
func (it Identity) NeedsIssuanceEvidence() bool {
	return it.Status == "issued" && (it.Kind == KindX509Certificate || it.Kind == "x509")
}

// IdentityTransitionReview reads the event edge and signing outcome in one
// snapshot. Approval and execution still bind the original lifecycle version.
// A worker can finish between preview and execution without changing that edge.
func (s *Store) IdentityTransitionReview(ctx context.Context, tenantID, id string) (Identity, uint64, IdentityIssuanceState, error) {
	var identity Identity
	var version uint64
	var signing IdentityIssuanceState
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		identity, version, err = s.IdentityApprovalTargetTx(ctx, tx, tenantID, id, false)
		if err != nil || !identity.NeedsIssuanceEvidence() {
			return err
		}
		states := make(map[string]IdentityIssuanceState, 1)
		if err := issuanceStatesTx(ctx, tx, tenantID, []string{identity.ID}, states); err != nil {
			return err
		}
		signing = states[identity.ID]
		return nil
	})
	return identity, version, signing, err
}

// IdentityIssuanceStates reads the exact requests and their certificates in
// the same snapshot. The caller passes only X.509 identities on the issued
// edge. No provider error, receiver payload or request key leaves this read.
func (s *Store) IdentityIssuanceStates(ctx context.Context, tenantID string, ids []string) (map[string]IdentityIssuanceState, error) {
	states := make(map[string]IdentityIssuanceState, len(ids))
	if len(ids) == 0 {
		return states, nil
	}
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return issuanceStatesTx(ctx, tx, tenantID, ids, states)
	})
	return states, err
}

// ApprovedRequestIssuanceStates restricts a page of approved requests to
// their own initial signing keys. A prepared identity without that transition
// has no signing observation. Never borrow another request's outcome.
func (s *Store) ApprovedRequestIssuanceStates(ctx context.Context, tenantID string, expected map[string]string) (map[string]IdentityIssuanceState, error) {
	states := make(map[string]IdentityIssuanceState, len(expected))
	if len(expected) == 0 {
		return states, nil
	}
	ids := make([]string, 0, len(expected))
	for id := range expected {
		ids = append(ids, id)
	}
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return issuanceStatesBoundTx(ctx, tx, tenantID, ids, states, expected)
	})
	return states, err
}

func issuanceStatesTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string, states map[string]IdentityIssuanceState) error {
	return issuanceStatesBoundTx(ctx, tx, tenantID, ids, states, nil)
}

func issuanceStatesBoundTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string, states map[string]IdentityIssuanceState, expected map[string]string) error {
	if expected == nil {
		for _, id := range ids {
			states[id] = IdentityIssuanceState{Status: IdentityIssuanceUnconfirmed, Unkeyed: true}
		}
	}
	// An agent handoff completes the CA command before the host creates its
	// key. Follow the exact child job, including its tenant and identity.
	rows, err := tx.Query(ctx, `
        SELECT t.identity_id::text,t.idempotency_key,coalesce(h.status,j.status,''),coalesce(h.id,0),
               coalesce(case when h.id is null then j.last_error else h.last_error end,'')
        FROM identity_transitions t
        LEFT JOIN outbox j ON j.tenant_id=t.tenant_id AND j.destination='ca.issue'
          AND j.idempotency_key='transition:'||t.idempotency_key
          AND convert_from(j.payload,'UTF8')::jsonb->>'identity_id'=t.identity_id::text
          AND convert_from(j.payload,'UTF8')::jsonb->>'to'='issued'
        LEFT JOIN outbox h ON h.tenant_id=t.tenant_id AND h.destination='endpoint.renew'
          AND h.idempotency_key='host-issue:issue:transition:'||t.idempotency_key
          AND h.required_agent_role IN ('host', 'host_led', 'network')
          AND convert_from(h.payload,'UTF8')::jsonb->>'identity_id'=t.identity_id::text
        WHERE t.tenant_id=$1 AND t.identity_id=ANY($2::uuid[])
          AND t.event_type='identity.issued' AND t.from_state='requested'
          AND t.to_state='issued' AND t.idempotency_key<>''`, tenantID, ids)
	if err != nil {
		return err
	}
	keys := map[string]string{}
	hosts := map[int64]string{}
	ambiguous := map[string]bool{}
	seen := map[string]bool{}
	var requests []string
	var jobs []int64
	for rows.Next() {
		var id, key, status, reason string
		var job int64
		if err := rows.Scan(&id, &key, &status, &job, &reason); err != nil {
			rows.Close()
			return err
		}
		if expected != nil {
			if expected[id] != key {
				continue
			}
		}
		// The transition has a key even when the outbox row was pruned or
		// its response is missing. Never substitute another delivered leaf.
		states[id] = IdentityIssuanceState{Status: IdentityIssuanceUnconfirmed}
		if seen[id] {
			ambiguous[id] = true
			continue
		}
		seen[id] = true
		switch status {
		case "pending", "processing":
			states[id] = IdentityIssuanceState{Status: IdentityIssuing, FailureCode: signingAttemptCode(status, reason, job != 0)}
		case "failed":
			states[id] = IdentityIssuanceState{Status: IdentityIssuanceFailed, FailureCode: issuanceFailureCode(reason, job != 0)}
		}
		key = "issue:transition:" + key
		if other, ok := keys[key]; ok {
			ambiguous[id], ambiguous[other] = true, true
		}
		keys[key] = id
		requests = append(requests, key)
		if job != 0 {
			hosts[job] = id
			jobs = append(jobs, job)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Read a bounded page of public results in one query. No owner, name,
	// timestamp or most-recent sibling certificate can stand in for the key.
	raw, refs := agentCSRJobsKeyArgs(tenantID, jobs)
	rows, err = tx.Query(ctx, `SELECT issuance_idempotency_key,issuance_event_id,certificate_der,certificate_pem,fingerprint,serial
        FROM certificates WHERE tenant_id=$1 AND issuance_idempotency_key<>''
        AND (issuance_idempotency_key=ANY($2::text[]) OR
          (cardinality($3::text[])>0 AND issuance_idempotency_key LIKE 'agentcsr:%' AND
           (split_part(issuance_idempotency_key,':',2)=ANY($3::text[]) OR
             (split_part(issuance_idempotency_key,':',2)='v2' AND split_part(issuance_idempotency_key,':',3)=ANY($4::text[])))))`,
		tenantID, requests, raw, refs)
	if err != nil {
		return err
	}
	defer rows.Close()
	material := map[string]bool{}
	for rows.Next() {
		var c Certificate
		if err := rows.Scan(&c.IssuanceIdempotencyKey, &c.IssuanceEventID, &c.CertificateDER, &c.CertificatePEM, &c.Fingerprint, &c.Serial); err != nil {
			return err
		}
		id := keys[c.IssuanceIdempotencyKey]
		if job, ok := AgentCSRJobID(tenantID, c.IssuanceIdempotencyKey); ok {
			id = hosts[job]
		}
		if id == "" {
			continue
		}
		if material[id] {
			ambiguous[id] = true
			continue
		}
		material[id] = true
		// Public material takes precedence over a late delivery failure.
		if _, _, err := c.RetainedPublicCertificate(); err == nil {
			states[id] = IdentityIssuanceState{Status: "issued"}
		} else {
			states[id] = IdentityIssuanceState{Status: IdentityIssuanceUnconfirmed}
		}
	}
	for id := range ambiguous {
		states[id] = IdentityIssuanceState{Status: IdentityIssuanceUnconfirmed}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if err := profileRefusalDetailsTx(ctx, tx, tenantID, states); err != nil {
		return err
	}
	return externalCAAnswerDetailsTx(ctx, tx, tenantID, states)
}

// profileRefusalDetailsTx adds the refusing rule to each state that ended on a
// profile refusal.
func profileRefusalDetailsTx(ctx context.Context, tx pgx.Tx, tenantID string, states map[string]IdentityIssuanceState) error {
	var refused []string
	for id, state := range states {
		if state.FailureCode == "certificate_profile_refused" {
			refused = append(refused, id)
		}
	}
	if len(refused) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text, profile_refusal ->> 'reason' FROM identities
		WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND profile_refusal IS NOT NULL`, tenantID, refused)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, reason string
		if err := rows.Scan(&id, &reason); err != nil {
			return err
		}
		state := states[id]
		state.FailureDetail = reason
		states[id] = state
	}
	return rows.Err()
}

// externalCAAnswerDetailsTx adds what an external CA answered to each state that
// has no certificate yet. A refused certificate ends the attempt: nothing more
// happens until a person allows another order.
func externalCAAnswerDetailsTx(ctx context.Context, tx pgx.Tx, tenantID string, states map[string]IdentityIssuanceState) error {
	var open []string
	for id, state := range states {
		if state.Status != "issued" {
			open = append(open, id)
		}
	}
	if len(open) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (identity_id) identity_id, `+externalCANoteColumns+` FROM external_ca_order_notes
		WHERE tenant_id = $1 AND identity_id = ANY($2::text[])
		ORDER BY identity_id, (kind = 'refused_certificate' AND NOT retry_allowed) DESC, noted_at DESC`, tenantID, open)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n ExternalCAOrderNote
		if err := rows.Scan(&id, &n.OperationKey, &n.AuthorityID, &n.IdentityID, &n.Kind, &n.Detail, &n.Serial, &n.Revocation,
			&n.Generation, &n.RetryAllowed, &n.NotedAt); err != nil {
			return err
		}
		state := states[id]
		switch {
		case n.Waiting():
			state = IdentityIssuanceState{Status: IdentityIssuanceFailed, FailureCode: enrollmentdiag.SignedProfileRefused,
				FailureDetail: n.Sentence()}
		case n.Kind == ExternalCAAnswer && state.FailureDetail == "":
			state.FailureDetail = n.Sentence()
		default:
			continue
		}
		states[id] = state
	}
	return rows.Err()
}
