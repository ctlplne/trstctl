// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/issuancerequest"
)

// ErrApprovalIssuanceApplicant identifies the original applicant even
// when a different operator requested the final signature.
var ErrApprovalIssuanceApplicant = fmt.Errorf("%w: original certificate applicant", ErrApprovalReviewerNotIndependent)

// Signing is a separate operation. Its requester is the operator who asked
// for the signature. The applicant is recorded on the earlier issuance
// request. Read the tenant's actual linkage, never a client-supplied name,
// identity attribute or idempotency key. Several intake records can name
// the same identity, so no one applicant can stand in for all of them.
func signingApplicantsTx(ctx context.Context, tx pgx.Tx, request OperationApprovalRequest) ([]string, error) {
	if request.ResourceKind != "identity" || request.Action != "issue" || request.FromState != "requested" {
		return nil, nil
	}
	id, err := uuid.Parse(request.ResourceID)
	if err != nil {
		// Only UUID identities can be linked by issuance_requests.identity_id.
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT requester FROM issuance_requests
  WHERE tenant_id=$1 AND identity_id=$2 LIMIT 1025`, request.TenantID, id)
	if err != nil {
		return nil, err
	}
	applicants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if len(applicants) > 1024 {
		return nil, fmt.Errorf("store: issuance applicants exceed review bound")
	}
	return applicants, nil
}

// signingIntakeApprovalTx reports whether the intake approval of the
// issuance request an identity was prepared from stands for that identity's
// signing approval. In the two-person way (one approval required) the person
// who approved the request is the one approver its signing needs, even when
// that person also starts signing: the applicant asked and the reviewer
// approved. It holds only for an identity prepared from exactly one approved
// request, when the signing evidence binds the request's own issue key and
// exactly the CSR the reviewer saw (none when the request carried none), and
// when a person other than the applicant, who did not mint the applicant's
// token, approved it, or the tenant's only operator approved their own request in
// single-operator mode. A count above one (for example under regulated
// governance) still needs independent signing votes.
func (s *Store) signingIntakeApprovalTx(ctx context.Context, tx pgx.Tx, request OperationApprovalRequest) (bool, error) {
	in, decider, ok, err := s.signingIntakeTx(ctx, tx, request)
	if err != nil || !ok {
		return false, err
	}
	if in.SoleOperator {
		// The tenant's only operator already decided this exact request with the
		// explicit single-operator mark, which its decision records. The mark
		// stands for the signature too while that person is still the only
		// operator and asks for the signature themselves. The request's event says
		// whether that held as it was made, and a replay trusts it: who the operators
		// are today does not change what was accepted then. A request from before the
		// event said so replays as it was accepted.
		if !authz.SameApprovalPrincipal(request.Requester, decider) {
			return false, nil
		}
		return request.IntakeStanding != IntakeStandingLapsed, nil
	}
	conflict, err := s.signingReviewerConflictTx(ctx, tx, request.TenantID, []string{in.Requester}, decider)
	if err != nil || conflict {
		return false, err
	}
	return true, nil
}

// SigningIntakeStandingTx says, for a signing request that an only operator's own approval of
// an issuance request would cover, whether that person is still the only operator now. It
// answers "" for any other request. The command that makes the request records the answer
// in the request's event.
func (s *Store) SigningIntakeStandingTx(ctx context.Context, tx pgx.Tx, request OperationApprovalRequest) (string, error) {
	in, decider, ok, err := s.signingIntakeTx(ctx, tx, request)
	if err != nil || !ok || !in.SoleOperator {
		return "", err
	}
	if !authz.SameApprovalPrincipal(request.Requester, decider) {
		return IntakeStandingLapsed, nil
	}
	standing, err := s.SingleOperatorStandingTx(ctx, tx, request.TenantID, decider, authz.ApprovalCertificates)
	if err != nil || !standing {
		return IntakeStandingLapsed, err
	}
	return IntakeStandingConfirmed, nil
}

type signingIntake struct {
	ID, Requester, DecidedBy, Status, CSRPEM string
	SoleOperator                             bool
}

// signingIntakeTx finds the approved issuance request that the signing request is for, when
// the evidence of the signing request binds it exactly.
func (s *Store) signingIntakeTx(ctx context.Context, tx pgx.Tx, request OperationApprovalRequest) (in signingIntake, decider string, ok bool, err error) {
	if request.RequiredApprovals != 1 || request.ResourceKind != "identity" || request.Action != "issue" || request.FromState != "requested" {
		return in, "", false, nil
	}
	id, err := uuid.Parse(request.ResourceID)
	if err != nil {
		return in, "", false, nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text, requester, decided_by, status, csr_pem, sole_operator
		FROM issuance_requests WHERE tenant_id=$1 AND identity_id=$2 LIMIT 2`, request.TenantID, id)
	if err != nil {
		return in, "", false, err
	}
	linked, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (signingIntake, error) {
		var in signingIntake
		err := row.Scan(&in.ID, &in.Requester, &in.DecidedBy, &in.Status, &in.CSRPEM, &in.SoleOperator)
		return in, err
	})
	if err != nil || len(linked) != 1 {
		return in, "", false, err
	}
	in = linked[0]
	decider = strings.TrimSpace(in.DecidedBy)
	csr := strings.TrimSpace(in.CSRPEM)
	if in.Status != "approved" || decider == "" ||
		strings.HasPrefix(decider, "auto-approval:") || strings.HasPrefix(decider, "trstctl:") {
		return in, "", false, nil
	}
	// The same digests ValidateLifecycleApprovalAttemptEvidence checks: the
	// request's deterministic issue key, and the CSR the reviewer approved.
	if !slices.Contains(request.EvidenceRefs, "idempotency-key-sha256:"+crypto.SHA256Hex([]byte("issuance-request-issue:"+in.ID))) {
		return in, "", false, nil
	}
	csrRefs := 0
	for _, ref := range request.EvidenceRefs {
		if strings.HasPrefix(ref, "csr-sha256:") {
			csrRefs++
		}
	}
	if csr == "" && csrRefs != 0 ||
		csr != "" && (csrRefs != 1 || !slices.Contains(request.EvidenceRefs, "csr-sha256:"+crypto.SHA256Hex([]byte(csr)))) {
		return in, "", false, nil
	}
	return in, decider, true, nil
}

func issuancePrincipalIDsTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) ([]string, error) {
	if owner, ok := authz.BundleRunPrincipal(subject); ok {
		subject = owner
	}
	var email, displayName string
	err := tx.QueryRow(ctx, `SELECT email,display_name FROM tenant_members WHERE tenant_id=$1 AND subject=$2`, tenantID, subject).Scan(&email, &displayName)
	if errors.Is(err, pgx.ErrNoRows) {
		return []string{subject}, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{subject, email, displayName}, nil
}

// Match the same tenant member identifiers used for intake decisions. A
// ticket may record the person's email or display name instead of a subject.
func (s *Store) signingReviewerConflictTx(ctx context.Context, tx pgx.Tx, tenantID string, applicants []string, reviewer string) (bool, error) {
	if len(applicants) == 0 {
		return false, nil
	}
	reviewerIDs, err := issuancePrincipalIDsTx(ctx, tx, tenantID, reviewer)
	if err != nil {
		return false, err
	}
	for _, applicant := range applicants {
		applicantIDs, err := issuancePrincipalIDsTx(ctx, tx, tenantID, applicant)
		if err != nil {
			return false, err
		}
		if issuancerequest.SameIdentity(applicantIDs, reviewerIDs) {
			return true, nil
		}
		conflict, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, applicant, reviewerIDs)
		if err != nil || conflict {
			return conflict, err
		}
	}
	return false, nil
}

// CheckSigningReviewerTx runs before a new decision is appended under the
// approval lock. A recorded decision remains an audit fact. Its authority
// is checked again by countIndependentOperationApprovalsTx before use.
func (s *Store) CheckSigningReviewerTx(ctx context.Context, tx pgx.Tx, request OperationApprovalRequest, reviewer string) error {
	applicants, err := signingApplicantsTx(ctx, tx, request)
	if err != nil {
		return err
	}
	conflict, err := s.signingReviewerConflictTx(ctx, tx, request.TenantID, applicants, reviewer)
	if err != nil {
		return err
	}
	if conflict {
		return ErrApprovalIssuanceApplicant
	}
	return nil
}

// PreparedSigningCSRs fetches the public requests for one bounded approval
// page. Both sides of the tenant-scoped link must agree. The caller still
// has to verify the mint attempt and CSR against the approval's evidence.
func (s *Store) PreparedSigningCSRs(ctx context.Context, tenantID string, identityIDs []string) (map[string]IssuanceRequest, error) {
	if len(identityIDs) == 0 {
		return nil, nil
	}
	if len(identityIDs) > 100 {
		return nil, errors.New("store: signing review exceeds one approval page")
	}
	out := make(map[string]IssuanceRequest, len(identityIDs))
	err := s.tenantQuery(ctx, tenantID, `SELECT i.id::text,r.id::text,r.csr_pem
  FROM identities i JOIN issuance_requests r ON r.tenant_id=i.tenant_id AND r.identity_id=i.id
    AND r.id::text=i.attributes->>'issuance_request_id'
  WHERE i.tenant_id=$1 AND r.tenant_id=$1 AND i.id=ANY($2::uuid[]) AND r.status='approved'`, []any{tenantID, identityIDs},
		func(rows pgx.Rows) error {
			for rows.Next() {
				var req IssuanceRequest
				if err := rows.Scan(&req.IdentityID, &req.ID, &req.CSRPEM); err != nil {
					return err
				}
				out[req.IdentityID] = req
			}
			return rows.Err()
		})
	return out, err
}

// ApprovalCover is the decision that stood for a signing approval which nobody
// gave on the signing request itself: the approval of the certificate request.
type ApprovalCover struct {
	IssuanceRequestID string    `json:"issuance_request_id"`
	DecidedBy         string    `json:"decided_by"`
	DecidedAt         time.Time `json:"decided_at"`
	SingleOperator    bool      `json:"single_operator,omitempty"`
}

// SigningCover says which certificate request decision covered a signing
// approval, or nil when its own reviewers gave it. A signing request is approved
// without any decision of its own only when that decision covers it
// (signingIntakeApprovalTx).
func (s *Store) SigningCover(ctx context.Context, tenantID, approvalID string) (*ApprovalCover, error) {
	var cover *ApprovalCover
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var found ApprovalCover
		err := tx.QueryRow(ctx, `SELECT r.id::text, r.decided_by, r.decided_at, r.sole_operator
			FROM operation_approval_requests a
			JOIN issuance_requests r ON r.tenant_id = a.tenant_id AND r.identity_id::text = a.resource_id
			WHERE a.tenant_id = $1 AND a.id::text = $2 AND a.resource_kind = 'identity' AND a.action = 'issue'
			  AND a.required_approvals = 1 AND a.status IN ('approved', 'consumed')
			  AND r.decided_at IS NOT NULL AND r.decided_by <> ''
			  AND NOT EXISTS (SELECT 1 FROM operation_approval_decisions d
			                   WHERE d.tenant_id = $1 AND d.request_id::text = $2)`, tenantID, approvalID).
			Scan(&found.IssuanceRequestID, &found.DecidedBy, &found.DecidedAt, &found.SingleOperator)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			found.DecidedAt = found.DecidedAt.UTC()
			cover = &found
		}
		return err
	})
	return cover, err
}
