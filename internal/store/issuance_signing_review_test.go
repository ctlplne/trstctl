// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestIssuanceSigningRechecksRecordedVotesAndQueueAfterUpgrade(t *testing.T) {
	s := newOperationApprovalStore(t)
	ctx := t.Context()
	const (
		identity  = "29174000-0000-4000-8000-000000000001"
		intake    = "29174000-0000-4000-8000-000000000002"
		applicant = "original-applicant@example.test"
		reviewer  = "login-applicant"
	)
	r := operationApprovalRequest("29174000-0000-4000-8000-000000000003", tenantA)
	r.ResourceID, r.Action, r.FromState, r.ToState = identity, "issue", "requested", "issued"
	r.ExpiresAt = time.Now().UTC().Add(time.Hour)
	r.RequiredApprovals = 1
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{
			TenantID: tenantA, Subject: reviewer, Email: applicant, DisplayName: "Lab Applicant", Source: "manual", Status: "active", CreatedAt: r.CreatedAt, UpdatedAt: r.CreatedAt,
		}); err != nil {
			return err
		}
		if err := s.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{ID: intake, TenantID: tenantA, Requester: applicant, Subject: "gateway.example.test", CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}); err != nil {
			return err
		}
		if err := s.ApplyIssuanceRequestDecidedTx(ctx, tx, tenantA, intake, "approved", "first reviewer", "approved", "", r.CreatedAt); err != nil {
			return err
		}
		return s.ApplyIssuanceRequestPreparedTx(ctx, tx, tenantA, intake, identity)
	}); err != nil {
		t.Fatal(err)
	}
	if err := applyOperationApprovalRequest(ctx, s, r); err != nil {
		t.Fatal(err)
	}
	vote := operationApprovalDecision(r, reviewer, "29174000-0000-4000-8000-000000000004")
	if err := applyOperationApprovalDecision(ctx, s, vote); !errors.Is(err, store.ErrApprovalReviewerNotIndependent) {
		t.Fatalf("new decision by applicant's member login: %v", err)
	}
	// An older deployment could have already accepted this decision. Retain
	// its audit history on replay, but require an independent replacement.
	for range 2 {
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyRecordedOperationApprovalDecisionTx(ctx, tx, vote)
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetOperationApproval(ctx, tenantA, r.ID)
	if err != nil || got.ApprovalCount != 0 || got.Status != store.ApprovalStatusPending {
		t.Fatalf("recorded vote status=%s count=%d err=%v", got.Status, got.ApprovalCount, err)
	}
	validate := func() error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := s.ValidateOperationApprovalUseTx(ctx, tx, tenantA, operationApprovalUse(r), operationApprovalBaseTime.Add(15*time.Minute))
			return err
		})
	}
	if err := validate(); !errors.Is(err, store.ErrApprovalNotReady) {
		t.Fatalf("old vote provided authority: %v", err)
	}
	checkList := func(status string, want bool) {
		t.Helper()
		rows, err := s.ListOperationApprovals(ctx, tenantA, status, 1)
		if err != nil {
			t.Fatal(err)
		}
		if (want && (len(rows) != 1 || rows[0].ID != r.ID || rows[0].Status != status)) || (!want && len(rows) != 0) {
			t.Errorf("%q list has %d rows, expected request present=%v", status, len(rows), want)
		}
	}
	checkList(store.ApprovalStatusPending, true)
	checkList(store.ApprovalStatusApproved, false)
	// A more recent approved operation must not displace the pending
	// request on a page limited to one row.
	newer := r
	newer.ID = "29174000-0000-4000-8000-000000000008"
	newer.ResourceID = "29174000-0000-4000-8000-000000000009"
	newer.CreatedAt = r.CreatedAt.Add(time.Minute)
	if err := applyOperationApprovalRequest(ctx, s, newer); err != nil {
		t.Fatal(err)
	}
	if err := applyOperationApprovalDecision(ctx, s, operationApprovalDecision(newer, "another reviewer", "29174000-0000-4000-8000-000000000010")); err != nil {
		t.Fatal(err)
	}
	checkList(store.ApprovalStatusPending, true)
	if err := applyOperationApprovalDecision(ctx, s, operationApprovalDecision(r, "independent", "29174000-0000-4000-8000-000000000005")); err != nil {
		t.Fatal(err)
	}
	if err := validate(); err != nil {
		t.Fatalf("independent replacement: %v", err)
	}
	checkList(store.ApprovalStatusPending, false)
	approved, err := s.ListOperationApprovalsPage(ctx, tenantA, store.OperationApprovalListOptions{
		Status: store.ApprovalStatusApproved, AfterCreatedAt: &newer.CreatedAt, AfterID: newer.ID, Limit: 1, Visibility: store.AllOperationApprovalDomains(),
	})
	if err != nil || len(approved) != 1 || approved[0].ID != r.ID || approved[0].Status != store.ApprovalStatusApproved || approved[0].ApprovalCount != 1 {
		t.Fatalf("approved page after replacement has %d rows, err=%v", len(approved), err)
	}
	// An unrelated tenant may use the same identity UUID. It has no link
	// to this tenant's issuance request.
	other := r
	other.TenantID, other.ID = tenantB, "29174000-0000-4000-8000-000000000006"
	if err := applyOperationApprovalRequest(ctx, s, other); err != nil {
		t.Fatal(err)
	}
	if err := applyOperationApprovalDecision(ctx, s, operationApprovalDecision(other, applicant, "29174000-0000-4000-8000-000000000007")); err != nil {
		t.Fatalf("unrelated tenant: %v", err)
	}
}
