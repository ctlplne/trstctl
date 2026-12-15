// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestDynamicLeaseRequestHistoryScopeAndTies(t *testing.T) {
	s := newStore(t)
	resetSecretIntegrationTables(t, s)
	seedTwoTenants(t, s)
	ctx := t.Context()
	stamp := time.Now().UTC().Truncate(time.Microsecond)
	record := func(tenant, id, subject, provider, role string) {
		t.Helper()
		epoch, err := s.DynamicSecretTenantEpoch(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		lease := store.DynamicSecretLease{ID: "lease-" + id, TenantID: tenant, TenantEpoch: epoch, RequestedBy: subject, Provider: provider, Role: role,
			IdempotencyKey: "request-" + id, RequestBinding: "binding-" + id, IssuedAt: stamp, UpdatedAt: stamp, ExpiresAt: stamp.Add(time.Minute), HardExpiresAt: stamp.Add(time.Hour)}
		payload, err := json.Marshal(projections.DynamicSecretIssueCommand{TenantEpoch: epoch, ID: lease.ID, IdempotencyKey: lease.IdempotencyKey, RequestBinding: lease.RequestBinding, Provider: provider, Role: role, ExpiresAt: lease.ExpiresAt, HardExpiresAt: lease.HardExpiresAt})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error { return s.ApplyDynamicSecretIssueIntentTx(ctx, tx, lease, payload) }); err != nil {
			t.Fatal(err)
		}
	}
	record(tenantA, "z", "owner", "retired", "reader")
	record(tenantA, "y", "owner", "project", dynsecret.DecoyRole)
	record(tenantA, "x", "colleague", "project", "reader")
	record(tenantA, "w", "", "project", "reader")
	record(tenantB, "v", "owner", "project", "reader")
	record(tenantA, "b", "owner", "project", "reader")
	record(tenantA, "a", "owner", "project", "reader")
	list := func(subject string, providers []string, at time.Time, id string) ([]store.DynamicLeaseReceipt, error) {
		return s.ListRequestedDynamicLeases(ctx, tenantA, subject, providers, dynsecret.DecoyRole, at, id, 1)
	}
	visible := []string{"project"}
	items, err := list("owner", visible, time.Time{}, "")
	if err != nil || len(items) != 1 || items[0].ID != "lease-b" || !items[0].RequestedAt.Equal(stamp) {
		t.Fatalf("first receipt did not match requester, provider or tenant (%v)", err)
	}
	items, err = list("owner", visible, items[0].RequestedAt, items[0].ID)
	if err != nil || len(items) != 1 || items[0].ID != "lease-a" {
		t.Fatalf("same-time request lost or repeated (%v)", err)
	}
	if rows, err := list("owner", nil, time.Time{}, ""); err != nil || len(rows) != 0 {
		t.Fatal("no visible providers must return an empty page")
	}
	if _, err := list("", visible, time.Time{}, ""); err == nil {
		t.Fatal("empty requester accepted")
	}
}
