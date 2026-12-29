// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/store"
)

// Two transactions contend on the exact owner, never the same UUID in
// another tenant. NOWAIT checks the lock itself without relying on timing.
func TestOwnerBindingSerializesWithScopedDeletion(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	id := uuid(tenantA, 1)
	for _, tenant := range []string{tenantA, tenantB} {
		seedAgentJobTenant(t, ctx, st, tenant)
		if err := st.UpsertOwner(ctx, store.Owner{ID: id, TenantID: tenant, Kind: store.OwnerService, Name: "Payroll"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := st.LockOwnerBindingTx(ctx, tx, tenantA, id); err != nil {
			return err
		}
		err := st.WithTenant(ctx, tenantA, func(other pgx.Tx) error {
			var n int
			return other.QueryRow(ctx, `SELECT 1 FROM owners WHERE tenant_id=$1 AND id=$2 FOR UPDATE NOWAIT`, tenantA, id).Scan(&n)
		})
		var collision *pgconn.PgError
		if !errors.As(err, &collision) || collision.Code != "55P03" {
			return errors.New("binding did not exclude a concurrent delete")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimApplicationSecretMutationFence(ctx, store.ApplicationSecretMutationFence{
		TenantID: tenantA, Name: "payroll/prepare", Operation: "create", EventID: uuid(tenantA, 2), EventType: "secret.created", SchemaVersion: 1, RequestBinding: strings.Repeat("a", 64),
		Payload: []byte(`{"action":"create","name":"payroll/prepare","owner_id":"` + id + `"}`),
	}); err != nil {
		t.Fatal(err)
	}
	check := func(tenant string) error {
		return st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return st.CheckOwnerDeletionTx(ctx, tx, tenant, id)
		})
	}
	if err := check(tenantA); !errors.Is(err, store.ErrOwnerInUse) {
		t.Fatalf("prepared command did not retain owner: %v", err)
	}
	if err := check(tenantB); err != nil {
		t.Fatalf("neighbor's reference blocked deletion: %v", err)
	}
}
