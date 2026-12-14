// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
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
