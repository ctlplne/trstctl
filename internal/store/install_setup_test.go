// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/store"
)

func applySecret(t *testing.T, s *store.Store, tenant, id, hash string, at time.Time) {
	t.Helper()
	err := s.WithTenant(context.Background(), tenant, func(tx pgx.Tx) error {
		return s.ApplySetupSecretIssuedTx(context.Background(), tx, tenant, store.SetupSecret{
			SecretID: id, Hash: hash, IssuedAt: at, ExpiresAt: at.Add(time.Hour), Delivery: "file",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInstallSetupTablesAreTenantIsolated(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	secret, err := firstrun.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	applySecret(t, s, tenantA, "00000000-0000-4000-8000-0000000000a1", firstrun.Hash(secret), now)

	if st, found, err := s.InstallStateFor(ctx, tenantA); err != nil || !found || st.State != store.InstallUnclaimed {
		t.Fatalf("A's state = %+v %v %v", st, found, err)
	}
	// B cannot read A's state or secret through its own context.
	if _, found, err := s.InstallStateFor(ctx, tenantB); err != nil || found {
		t.Fatalf("B reads A's install state: found=%v err=%v", found, err)
	}
	if _, found, err := s.ActiveSetupSecret(ctx, tenantB); err != nil || found {
		t.Fatalf("B reads A's setup secret: found=%v err=%v", found, err)
	}
	if _, ok, err := s.VerifySetupSecret(ctx, tenantB, secret, now); err != nil || ok {
		t.Fatalf("A's secret verifies against B: ok=%v err=%v", ok, err)
	}
	// A direct cross-tenant SELECT inside B's transaction sees nothing, and B cannot write A's rows.
	err = s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM setup_secrets`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("B sees %d setup secrets (%v)", n, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM install_state`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("B sees %d install states (%v)", n, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// B cannot write A's rows: the policy refuses the insert.
	err = s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO install_state (tenant_id, state, updated_at) VALUES ($1, 'claimed', now())`, tenantA)
		return err
	})
	if err == nil {
		t.Fatal("B wrote A's install state")
	}
}

func TestInstallSetupProjectionSupersedesClaimsAndRefusesAfterClaim(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	one, _ := firstrun.GenerateSecret()
	two, _ := firstrun.GenerateSecret()
	const id1, id2 = "00000000-0000-4000-8000-0000000000b1", "00000000-0000-4000-8000-0000000000b2"
	applySecret(t, s, tenantA, id1, firstrun.Hash(one), now)
	applySecret(t, s, tenantA, id2, firstrun.Hash(two), now.Add(time.Minute))
	if _, ok, _ := s.VerifySetupSecret(ctx, tenantA, one, now); ok {
		t.Fatal("a superseded secret verifies")
	}
	if got, ok, _ := s.VerifySetupSecret(ctx, tenantA, two, now.Add(time.Minute)); !ok || got.SecretID != id2 {
		t.Fatalf("live secret = %+v ok=%v", got, ok)
	}
	if _, ok, _ := s.VerifySetupSecret(ctx, tenantA, two, now.Add(2*time.Hour)); ok {
		t.Fatal("an expired secret verifies")
	}
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyInstallClaimedTx(ctx, tx, tenantA, id2, "admin", "", now.Add(2*time.Minute))
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.VerifySetupSecret(ctx, tenantA, two, now.Add(3*time.Minute)); ok {
		t.Fatal("a consumed secret verifies")
	}
	// After the claim, a later issuance event changes nothing.
	three, _ := firstrun.GenerateSecret()
	applySecret(t, s, tenantA, "00000000-0000-4000-8000-0000000000b3", firstrun.Hash(three), now.Add(4*time.Minute))
	if _, found, _ := s.ActiveSetupSecret(ctx, tenantA); found {
		t.Fatal("a claimed install holds a live secret")
	}
	if st, _, _ := s.InstallStateFor(ctx, tenantA); st.State != store.InstallClaimed || st.ClaimedBy != "admin" {
		t.Fatalf("state = %+v", st)
	}
}
