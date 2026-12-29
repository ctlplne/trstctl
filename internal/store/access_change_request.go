// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

var (
	ErrAccessChangeRequestTerminal   = errors.New("access change request is already terminal")
	ErrAccessChangeDecisionDuplicate = errors.New("access change request decision already recorded")
	ErrAccessChangeActorUnauthorized = errors.New("access change actor claim does not match the authenticated subject")
)

// AccessChangeRequest is an event-sourced approval / PR change-management request
// for non-human identity access. It carries metadata and evidence refs only.
type AccessChangeRequest struct {
	ID                string
	TenantID          string
	RequestedAction   string
	RequesterSubject  string
	NHIID             string
	NHIKind           string
	DisplayName       string
	OwnerRef          string
	Resource          string
	Entitlement       string
	ChangeRef         string
	ChangeSystem      string
	ChangeURL         string
	Risk              string
	Reason            string
	EvidenceRefs      []string
	Status            string
	RequiredApprovals int
	ApprovalCount     int
	CreatedAt         time.Time
	UpdatedAt         time.Time
	CompletedAt       *time.Time
	Decisions         []AccessChangeDecision
}

// AccessChangeDecision is a distinct approver decision for an access-change request.
type AccessChangeDecision struct {
	RequestID            string
	ApproverSubject      string
	Decision             string
	Reason               string
	DecisionEvidenceRefs []string
	DecidedAt            time.Time
	// SoleOperator marks the requester's own approval under the tenant's
	// single-operator mode. It stands for the whole required count.
	SoleOperator bool
}

// CheckAccessChangeDecisionAuthorityTx serializes decisions for one request and
// rejects unauthorized or duplicate actors before the decision event append.
func (s *Store) CheckAccessChangeDecisionAuthorityTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, approver string) error {
	return s.CheckAccessChangeDecisionAuthoritySoleTx(ctx, tx, tenantID, requestID, approver, false)
}

// CheckAccessChangeDecisionAuthoritySoleTx is the authority check with the
// explicit single-operator mark. With it the approver must be the requester and
// the tenant must hold single-operator standing, checked live under the same
// row lock that serializes the request's decisions.
func (s *Store) CheckAccessChangeDecisionAuthoritySoleTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, approver string, soleOperator bool) error {
	var requester, status string
	var required int
	err := tx.QueryRow(ctx,
		`SELECT requester_subject, status, required_approvals
		   FROM access_change_requests
		  WHERE tenant_id = $1 AND id = $2
		  FOR UPDATE`, tenantID, requestID).Scan(&requester, &status, &required)
	if err != nil {
		return err
	}
	if soleOperator {
		own := false
		if approver != "" {
			if own, err = s.OwnRequestTx(ctx, tx, tenantID, requester, approver); err != nil {
				return err
			}
		}
		if !own {
			return ErrApprovalSoleOperatorNotRequester
		}
		standing, err := s.SingleOperatorStandingTx(ctx, tx, tenantID, approver, authz.ApprovalAccessChanges)
		if err != nil {
			return err
		}
		if !standing {
			return ErrApprovalSoleOperatorUnavailable
		}
	} else {
		if approver == "" {
			return ErrAccessChangeActorUnauthorized
		}
		if approver == requester {
			return ErrApprovalSelfDecision
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, requester, []string{approver})
		if err != nil {
			return err
		}
		if minter {
			return ErrAccessChangeActorUnauthorized
		}
	}
	count, err := s.countIndependentAccessChangeApprovalsTx(ctx, tx, tenantID, requestID, requester, required)
	if err != nil {
		return err
	}
	if status == "denied" || (status == "approved" && count >= required) {
		return fmt.Errorf("%w: request %s is %s", ErrAccessChangeRequestTerminal, requestID, status)
	}
	var alreadyDecided bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (
		    SELECT 1 FROM access_change_request_decisions
		     WHERE tenant_id = $1 AND request_id = $2 AND approver_subject = $3
		)`, tenantID, requestID, approver).Scan(&alreadyDecided); err != nil {
		return err
	}
	if alreadyDecided {
		return fmt.Errorf("%w: %s already decided request %s", ErrAccessChangeDecisionDuplicate, approver, requestID)
	}
	return nil
}

// ApplyAccessChangeRequestCreatedTx projects a request-created event. Replays are
// deterministic because the event supplies the request id and timestamp.
func (s *Store) ApplyAccessChangeRequestCreatedTx(ctx context.Context, tx pgx.Tx, r AccessChangeRequest) error {
	refs := r.EvidenceRefs
	if refs == nil {
		refs = []string{}
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO access_change_requests
		        (tenant_id, id, requested_action, requester_subject, nhi_id, nhi_kind, display_name,
		         owner_ref, resource, entitlement, change_ref, change_system, change_url, risk, reason,
		         evidence_refs, status, required_approvals, approval_count, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7,
		         $8, $9, $10, $11, $12, $13, $14, $15,
		         $16, 'pending', $17, 0, $18, $18)
		 ON CONFLICT (tenant_id, id) DO NOTHING`,
		r.TenantID, r.ID, r.RequestedAction, r.RequesterSubject, r.NHIID, r.NHIKind, r.DisplayName,
		r.OwnerRef, r.Resource, r.Entitlement, r.ChangeRef, r.ChangeSystem, r.ChangeURL, r.Risk, r.Reason,
		refs, r.RequiredApprovals, r.CreatedAt)
	return err
}

// ApplyAccessChangeRequestDecidedTx projects one approval or denial. A second
// decision by the same approver or any decision after terminal state fails closed;
// HTTP idempotent replays are answered before they reach this projector.
func (s *Store) ApplyAccessChangeRequestDecidedTx(ctx context.Context, tx pgx.Tx, tenantID string, d AccessChangeDecision) error {
	var status, requester string
	var required int
	err := tx.QueryRow(ctx,
		`SELECT status, required_approvals, requester_subject
		   FROM access_change_requests
		  WHERE tenant_id = $1
		    AND id = $2
		  FOR UPDATE`,
		tenantID, d.RequestID).Scan(&status, &required, &requester)
	if err != nil {
		return err
	}
	priorCount, err := s.countIndependentAccessChangeApprovalsTx(ctx, tx, tenantID, d.RequestID, requester, required)
	if err != nil {
		return err
	}
	if status == "denied" || (status == "approved" && priorCount >= required) {
		return fmt.Errorf("%w: request %s is %s", ErrAccessChangeRequestTerminal, d.RequestID, status)
	}

	refs := d.DecisionEvidenceRefs
	if refs == nil {
		refs = []string{}
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO access_change_request_decisions
		        (tenant_id, request_id, approver_subject, decision, reason, decision_evidence_refs, decided_at, sole_operator)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (tenant_id, request_id, approver_subject) DO NOTHING`,
		tenantID, d.RequestID, d.ApproverSubject, d.Decision, d.Reason, refs, d.DecidedAt, d.SoleOperator)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s already decided request %s", ErrAccessChangeDecisionDuplicate, d.ApproverSubject, d.RequestID)
	}
	count, err := s.countIndependentAccessChangeApprovalsTx(ctx, tx, tenantID, d.RequestID, requester, required)
	if err != nil {
		return err
	}

	if d.Decision == "denied" {
		_, err = tx.Exec(ctx,
			`UPDATE access_change_requests r
			   SET status = 'denied',
			       approval_count = $3,
			       completed_at = $4,
			       updated_at = $4
			 WHERE r.tenant_id = $1
			   AND r.id = $2`,
			tenantID, d.RequestID, count, d.DecidedAt)
		return err
	}

	_, err = tx.Exec(ctx,
		`UPDATE access_change_requests r
		   SET approval_count = $3,
		       status = CASE WHEN $3::integer >= $4::integer THEN 'approved' ELSE 'pending' END,
		       completed_at = CASE WHEN $3::integer >= $4::integer THEN COALESCE(r.completed_at, $5::timestamptz) ELSE NULL END,
		       updated_at = $5
		 WHERE r.tenant_id = $1
		   AND r.id = $2`,
		tenantID, d.RequestID, count, required, d.DecidedAt)
	return err
}

func (s *Store) countIndependentAccessChangeApprovalsTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, requester string, required int) (int, error) {
	decisions, err := s.listAccessChangeDecisionsTx(ctx, tx, tenantID, requestID)
	if err != nil {
		return 0, err
	}
	return s.independentAccessChangeApprovalCountTx(ctx, tx, tenantID, requester, required, decisions)
}

func (s *Store) independentAccessChangeApprovalCountTx(ctx context.Context, tx pgx.Tx, tenantID, requester string, required int, decisions []AccessChangeDecision) (int, error) {
	for _, d := range decisions {
		if d.Decision == "approved" && d.SoleOperator {
			// A recorded single-operator approval stands for the whole count.
			return required, nil
		}
	}
	count := 0
	for _, d := range decisions {
		if d.Decision != "approved" || d.ApproverSubject == requester {
			continue
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, requester, []string{d.ApproverSubject})
		if err != nil {
			return 0, err
		}
		if !minter {
			count++
		}
	}
	return count, nil
}

func (s *Store) effectiveAccessChangeRequestTx(ctx context.Context, tx pgx.Tx, r AccessChangeRequest) (AccessChangeRequest, error) {
	count, err := s.independentAccessChangeApprovalCountTx(ctx, tx, r.TenantID, r.RequesterSubject, r.RequiredApprovals, r.Decisions)
	if err != nil {
		return AccessChangeRequest{}, err
	}
	r.ApprovalCount = count
	if r.Status == "approved" && count < r.RequiredApprovals {
		r.Status = "pending"
		r.CompletedAt = nil
	}
	return r, nil
}

// ApplyAccessChangeRequestDecidedReplayTx keeps the first recorded decision by
// one approver when an older log contains a second event that the command side
// appended before its pre-append authority fence existed. Only historical
// projection callers use this method. Live commands still use the strict
// ApplyAccessChangeRequestDecidedTx path and reject the duplicate.
func (s *Store) ApplyAccessChangeRequestDecidedReplayTx(ctx context.Context, tx pgx.Tx, tenantID string, d AccessChangeDecision) (bool, error) {
	var prior bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (
		    SELECT 1 FROM access_change_request_decisions
		     WHERE tenant_id = $1 AND request_id = $2 AND approver_subject = $3
		)`, tenantID, d.RequestID, d.ApproverSubject).Scan(&prior); err != nil {
		return false, err
	}
	if prior {
		return true, nil
	}
	return false, s.ApplyAccessChangeRequestDecidedTx(ctx, tx, tenantID, d)
}

// GetAccessChangeRequest loads a request with its decisions under tenant RLS.
func (s *Store) GetAccessChangeRequest(ctx context.Context, tenantID, id string) (AccessChangeRequest, error) {
	var out AccessChangeRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		req, err := scanAccessChangeRequest(tx.QueryRow(ctx,
			`SELECT tenant_id::text, id::text, requested_action, requester_subject, nhi_id, nhi_kind, display_name,
			        owner_ref, resource, entitlement, change_ref, change_system, change_url, risk, reason,
			        evidence_refs, status, required_approvals, approval_count, created_at, updated_at, completed_at
			   FROM access_change_requests
			  WHERE tenant_id = $1
			    AND id = $2`,
			tenantID, id))
		if err != nil {
			return err
		}
		decisions, err := s.listAccessChangeDecisionsTx(ctx, tx, tenantID, id)
		if err != nil {
			return err
		}
		req.Decisions = decisions
		out, err = s.effectiveAccessChangeRequestTx(ctx, tx, req)
		return err
	})
	return out, err
}

// ListAccessChangeRequestsPage lists access-change request headers with stable UUID keyset pagination.
func (s *Store) ListAccessChangeRequestsPage(ctx context.Context, tenantID, after string, limit int) ([]AccessChangeRequest, error) {
	if after == "" {
		after = ZeroUUID
	}
	var out []AccessChangeRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, id::text, requested_action, requester_subject, nhi_id, nhi_kind, display_name,
			        owner_ref, resource, entitlement, change_ref, change_system, change_url, risk, reason,
			        evidence_refs, status, required_approvals, approval_count, created_at, updated_at, completed_at
			   FROM access_change_requests
			  WHERE tenant_id = $1
			    AND id > $2
			  ORDER BY access_change_requests.id
			  LIMIT $3`,
			tenantID, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			req, err := scanAccessChangeRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, req)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for i := range out {
			decisions, err := s.listAccessChangeDecisionsTx(ctx, tx, tenantID, out[i].ID)
			if err != nil {
				return err
			}
			out[i].Decisions = decisions
			out[i], err = s.effectiveAccessChangeRequestTx(ctx, tx, out[i])
			if err != nil {
				return err
			}
			out[i].Decisions = nil
		}
		return nil
	})
	return out, err
}

func (s *Store) listAccessChangeDecisionsTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string) ([]AccessChangeDecision, error) {
	rows, err := tx.Query(ctx,
		`SELECT request_id::text, approver_subject, decision, reason, decision_evidence_refs, decided_at, sole_operator
		   FROM access_change_request_decisions
		  WHERE tenant_id = $1
		    AND request_id = $2
		  ORDER BY decided_at, approver_subject`,
		tenantID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessChangeDecision
	for rows.Next() {
		var d AccessChangeDecision
		if err := rows.Scan(&d.RequestID, &d.ApproverSubject, &d.Decision, &d.Reason, &d.DecisionEvidenceRefs, &d.DecidedAt, &d.SoleOperator); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanAccessChangeRequest(row pgx.Row) (AccessChangeRequest, error) {
	var r AccessChangeRequest
	err := row.Scan(&r.TenantID, &r.ID, &r.RequestedAction, &r.RequesterSubject, &r.NHIID, &r.NHIKind,
		&r.DisplayName, &r.OwnerRef, &r.Resource, &r.Entitlement, &r.ChangeRef, &r.ChangeSystem,
		&r.ChangeURL, &r.Risk, &r.Reason, &r.EvidenceRefs, &r.Status, &r.RequiredApprovals,
		&r.ApprovalCount, &r.CreatedAt, &r.UpdatedAt, &r.CompletedAt)
	return r, err
}
