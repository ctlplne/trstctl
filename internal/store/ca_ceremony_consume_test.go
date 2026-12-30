// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

func consumeCeremonyForTest(t *testing.T, s *store.Store, ceremonyID, expectedPurpose string) error {
	t.Helper()
	return s.WithTenant(context.Background(), tenantA, func(tx pgx.Tx) error {
		_, err := s.ConsumeKeyCeremonyTx(context.Background(), tx, tenantA, ceremonyID, expectedPurpose)
		return err
	})
}

func approveCeremonyWithEvidenceForTest(t *testing.T, s *store.Store, ceremonyID, custodian, eventID string, seq uint64) int {
	t.Helper()
	ctx := context.Background()
	count, needsEvidence, err := s.ReserveKeyCeremonyApproval(ctx, tenantA, ceremonyID, custodian)
	if err != nil {
		t.Fatalf("ReserveKeyCeremonyApproval(%s): %v", custodian, err)
	}
	if !needsEvidence {
		return count
	}
	count, err = s.AttachKeyCeremonyApprovalEvidence(ctx, tenantA, ceremonyID, custodian, eventID, seq)
	if err != nil {
		t.Fatalf("AttachKeyCeremonyApprovalEvidence(%s): %v", custodian, err)
	}
	return count
}

func TestKeyCeremonyRejectsHistoricalDelegatedMinter(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	if _, err := s.CreateAPIToken(ctx, store.APITokenRecord{TenantID: tenantA, TokenHash: privacy.SubjectRef(tenantA, "cr972-ca-holder"), Subject: "cr972-ca-service", MintedBy: "cr972-ca-minter"}); err != nil {
		t.Fatal(err)
	}
	ceremonyID, err := s.CreateKeyCeremony(ctx, tenantA, "root", "cr972-ca-service", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReserveKeyCeremonyApproval(ctx, tenantA, ceremonyID, "cr972-ca-minter"); !errors.Is(err, store.ErrSelfApproval) {
		t.Fatalf("token minter reserved an approval on their own ceremony: %v", err)
	}
	if _, _, err := s.ReserveKeyCeremonyApproval(ctx, tenantA, ceremonyID, "independent"); err != nil {
		t.Fatalf("independent custodian refused: %v", err)
	}
	record, err := s.GetKeyCeremony(ctx, tenantA, ceremonyID)
	if err != nil || record.RecordedApprovals != 0 || record.Approvals != 0 || record.SoleOperator {
		t.Fatalf("a reservation without an event cannot count as a recorded approval: %+v (%v)", record, err)
	}
}

func TestRetainedDelegatedMinterCeremonyEvidenceCannotReachQuorum(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	const opener, minter = "cr972-old-ca-service", "cr972-old-ca-minter"
	if _, err := s.CreateAPIToken(ctx, store.APITokenRecord{TenantID: tenantA, TokenHash: privacy.SubjectRef(tenantA, "cr972-old-ca-holder"), Subject: opener, MintedBy: minter}); err != nil {
		t.Fatal(err)
	}
	ceremonyID, err := s.CreateKeyCeremony(ctx, tenantA, "root", opener, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyKeyCeremonyApprovedTx(ctx, tx, tenantA, ceremonyID, minter,
			"77000000-0000-4000-8000-000000000978", 1, time.Now().UTC())
	}); err != nil {
		t.Fatalf("project retained minter evidence: %v", err)
	}
	record, err := s.GetKeyCeremony(ctx, tenantA, ceremonyID)
	if err != nil || record.RecordedApprovals != 1 || record.Approvals != 0 || record.SoleOperator {
		t.Fatalf("retained minter approval must remain visible with no quorum credit: %+v (%v)", record, err)
	}
	if err := consumeCeremonyForTest(t, s, ceremonyID, "root"); !errors.Is(err, store.ErrKeyCeremonyQuorumNotMet) {
		t.Errorf("retained minter evidence authorized new CA: %v", err)
	}
}

func TestConsumeKeyCeremonyTxIsSingleUseAndPurposeBound(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)

	ceremonyID, err := s.CreateKeyCeremony(ctx, tenantA, "root", "alice", 2)
	if err != nil {
		t.Fatalf("CreateKeyCeremony: %v", err)
	}
	approveCeremonyWithEvidenceForTest(t, s, ceremonyID, "bob", "ev-bob", 1)
	if err := consumeCeremonyForTest(t, s, ceremonyID, "root"); !errors.Is(err, store.ErrKeyCeremonyQuorumNotMet) {
		t.Fatalf("consume below quorum = %v, want ErrKeyCeremonyQuorumNotMet", err)
	} else {
		var short *store.KeyCeremonyQuorumError
		if !errors.As(err, &short) || short.Approvals != 1 || short.Threshold != 2 {
			t.Fatalf("consume below quorum = %v, want the count of 1 of 2", err)
		}
	}
	if err := consumeCeremonyForTest(t, s, ceremonyID, "intermediate:parent"); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		t.Fatalf("consume with wrong purpose = %v, want ErrKeyCeremonyPurposeMismatch", err)
	}
	approveCeremonyWithEvidenceForTest(t, s, ceremonyID, "carol", "ev-carol", 2)
	if err := consumeCeremonyForTest(t, s, ceremonyID, "root"); err != nil {
		t.Fatalf("consume with quorum and purpose: %v", err)
	}
	got, err := s.GetKeyCeremony(ctx, tenantA, ceremonyID)
	if err != nil {
		t.Fatalf("GetKeyCeremony: %v", err)
	}
	if got.Status != "completed" {
		t.Fatalf("status after consume = %q, want completed", got.Status)
	}
	if err := consumeCeremonyForTest(t, s, ceremonyID, "root"); !errors.Is(err, store.ErrKeyCeremonyNotPending) {
		t.Fatalf("consume completed ceremony = %v, want ErrKeyCeremonyNotPending", err)
	}
}

// A ceremony keeps the settings that its custodians reviewed, so that a request that differs can say which.
func TestKeyCeremonyKeepsTheSettingsThatWereReviewed(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	const reviewed = `{"common name":"Root A"}`
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyKeyCeremonyStartedTx(ctx, tx, store.KeyCeremony{
			ID: "8c4c3a52-6bd0-4d9e-9a3e-1f6f43a3f101", TenantID: tenantA, Purpose: "root:abc", Threshold: 2, Opener: "opener", Reviewed: reviewed,
		})
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetKeyCeremony(ctx, tenantA, "8c4c3a52-6bd0-4d9e-9a3e-1f6f43a3f101")
	if err != nil || got.Reviewed != reviewed {
		t.Fatalf("reviewed settings = %q, %v", got.Reviewed, err)
	}
}
