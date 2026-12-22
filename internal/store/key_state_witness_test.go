// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// keyStateAdmissionLockKeyForTest is the session-level key of the key-state admission
// (key_state_admission.go).
const keyStateAdmissionLockKeyForTest int64 = 0x6b737461746541

// endAdmissionSession ends the PostgreSQL backend that holds the admission, as a server
// or network failure would.
func endAdmissionSession(t *testing.T, s *store.Store) {
	t.Helper()
	var ended int
	//trstctl:system-query — owned integration database; terminates only the backend holding the key-state admission lock, to model a lost cross-tenant system session.
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM (
		SELECT pg_terminate_backend(pid, 5000) FROM pg_locks
		WHERE locktype='advisory' AND granted AND objsubid=1
		AND classid=(($1::bigint>>32)&4294967295)::oid AND objid=($1::bigint&4294967295)::oid) AS k`,
		keyStateAdmissionLockKeyForTest).Scan(&ended); err != nil || ended != 1 {
		t.Fatalf("ended %d admission sessions: %v", ended, err)
	}
}

// Once the session behind an admission is gone, nothing that depended on it commits:
// not one of several transactions open at that moment, whichever asks first, and not a
// statement that travels with its own COMMIT.
func TestNothingCommitsUnderALostAdmission(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	lost := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrKeyStateAdmissionUnavailable) {
			t.Errorf("%s under a lost admission returned %v; want ErrKeyStateAdmissionUnavailable", what, err)
		}
	}
	insert := func(ctx context.Context, tx pgx.Tx, name string) {
		t.Helper()
		if _, err := tx.Exec(ctx, insertOwner, tenantA, name); err != nil {
			t.Fatal(err)
		}
	}
	err := s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(admitted context.Context) error {
		err := s.WithTenant(admitted, tenantA, func(outer pgx.Tx) error {
			owned, err := s.BindKeyStateOwnerTx(admitted, outer, tenantA, store.KeyStateShared)
			if err != nil {
				return err
			}
			insert(owned, outer, "lost-outer")
			lost("a second transaction's commit", s.WithTenant(admitted, tenantA, func(inner pgx.Tx) error {
				insert(admitted, inner, "lost-inner")
				endAdmissionSession(t, s)
				// Both transactions are open and both ask: the one that finds out first
				// must not hide it from the other.
				lost("the owner's check", s.RequireKeyStateOwnerTx(owned, outer, tenantA, store.KeyStateShared))
				_, bindErr := s.BindKeyStateOwnerTx(admitted, inner, tenantA, store.KeyStateShared)
				lost("a new owner", bindErr)
				return nil
			}))
			_, execErr := s.ExecTenant(admitted, tenantA, insertOwner, tenantA, "lost-exec")
			lost("a one-statement write", execErr)
			lost("a one-statement read", s.TenantQueryRowForTest(admitted, tenantA, `SELECT count(*) FROM owners`, nil, func(row pgx.Row) error {
				var n int
				return row.Scan(&n)
			}))
			return nil
		})
		lost("the first transaction's commit", err)
		return nil
	})
	if err == nil {
		t.Error("releasing an admission whose session is gone reported success")
	}
	for _, name := range []string{"lost-outer", "lost-inner", "lost-exec"} {
		if n := ownerNamed(t, s, name); n != 0 {
			t.Errorf("%d rows of %s were committed", n, name)
		}
	}
	noSessionInTransaction(t, s)
}

// An admission of its own does not vouch for another one that is lost: each has its own
// witness, and one that stands lets its transactions commit.
func TestAnAdmissionVouchesOnlyForItself(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	err := s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(first context.Context) error {
		return s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(second context.Context) error {
			for name, admitted := range map[string]context.Context{"stands-first": first, "stands-second": second} {
				if _, err := s.ExecTenant(admitted, tenantA, insertOwner, tenantA, name); err != nil {
					return err
				}
				if n := ownerNamed(t, s, name); n != 1 {
					t.Errorf("%s committed %d rows, want 1", name, n)
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}
