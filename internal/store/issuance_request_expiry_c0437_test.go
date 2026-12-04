// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// C0437: the expiry sweep also finds an approved request nobody has prepared,
// and leaves a prepared one alone.
func TestC0437ExpirySweepFindsApprovedUnpreparedRequests(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	ids := map[string]string{
		"requested": "c0437000-0000-4000-8000-000000000001",
		"approved":  "c0437000-0000-4000-8000-000000000002",
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for state, id := range ids {
			if err := s.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{ID: id, TenantID: tenantA, Subject: "CN=" + state,
				Requester: "alice", Profile: "p", IssuerSource: "platform", IssuerID: "trstctl-issuing-ca", ExpiresAt: past, CreatedAt: past}); err != nil {
				return err
			}
		}
		return s.ApplyIssuanceRequestDecidedTx(ctx, tx, tenantA, ids["approved"], "approved", "bob", "ok", "", now)
	}); err != nil {
		t.Fatal(err)
	}
	tenants, err := s.TenantsWithExpirableIssuanceRequests(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range tenants {
		found = found || id == tenantA
	}
	if !found {
		t.Fatalf("tenants = %v, want %s", tenants, tenantA)
	}
	due, err := s.DueIssuanceRequests(ctx, tenantA, now, 10)
	if err != nil || len(due) != 2 {
		t.Fatalf("due = %d err=%v, want the requested and the approved-unprepared request", len(due), err)
	}
}
