// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestLocalAccountBackoffScheduleIsADelayNeverALock(t *testing.T) {
	want := []time.Duration{0, 0, 0, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for n, w := range want {
		if got := store.LocalAccountBackoff(n); got != w {
			t.Errorf("backoff(%d) = %s, want %s", n, got, w)
		}
	}
	if got := store.LocalAccountBackoff(1_000_000); got != 15*time.Minute {
		t.Errorf("backoff never exceeds the cap: %s", got)
	}
}

func TestLocalAccountFailuresBackOffAndClear(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	for i := 1; i <= 7; i++ {
		until, err := s.NoteLocalAccountFailure(ctx, tenantA, "acct", now)
		if err != nil {
			t.Fatal(err)
		}
		if want := now.Add(store.LocalAccountBackoff(i)); !until.Equal(want) {
			t.Fatalf("failure %d blocks until %s, want %s", i, until, want)
		}
		got, err := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeAccount, "acct", now)
		// The first LocalFreeFailures cost no wait, so nothing is blocked yet.
		if wantBlocked := store.LocalAccountBackoff(i) > 0; err != nil || (wantBlocked && !got.Equal(until)) || (!wantBlocked && !got.IsZero()) {
			t.Fatalf("failure %d: blocked until %s (%v), want blocked=%t until %s", i, got, err, wantBlocked, until)
		}
	}
	// The block ends by itself.
	if got, _ := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeAccount, "acct", now.Add(15*time.Minute+time.Second)); !got.IsZero() {
		t.Fatalf("still blocked after the cap: %s", got)
	}
	// Another tenant's counter is separate, and a success clears this one.
	if got, _ := s.LocalSigninBlockedUntil(ctx, tenantB, store.LocalScopeAccount, "acct", now); !got.IsZero() {
		t.Fatal("tenant B sees A's block")
	}
	if err := s.ClearLocalSigninFailures(ctx, tenantA, store.LocalScopeAccount, "acct"); err != nil {
		t.Fatal(err)
	}
	until, _ := s.NoteLocalAccountFailure(ctx, tenantA, "acct", now)
	// A cleared counter starts again from its first failure, which is free.
	if !until.Equal(now.Add(store.LocalAccountBackoff(1))) {
		t.Fatalf("a cleared counter restarted at %s", until.Sub(now))
	}
}

func TestLocalSigninThrottleWindowsPerSourceAndGlobal(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	const window, limit = 10 * time.Minute, 3
	for i := 1; i <= limit; i++ {
		until, err := s.NoteLocalSigninFailure(ctx, tenantA, store.LocalScopeClaimSource, "10.0.0.1", now, window, limit)
		if err != nil {
			t.Fatal(err)
		}
		if blocked := !until.IsZero(); blocked != (i == limit) {
			t.Fatalf("failure %d blocked=%v", i, blocked)
		}
	}
	if until, _ := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeClaimSource, "10.0.0.1", now.Add(time.Minute)); !until.Equal(now.Add(window)) {
		t.Fatalf("source block ends %s, want %s", until, now.Add(window))
	}
	// Another source network is not blocked by it.
	if until, _ := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeClaimSource, "10.0.0.2", now); !until.IsZero() {
		t.Fatal("a second source is blocked by the first")
	}
	// The global counter trips on failures from many sources.
	for i := 1; i <= limit; i++ {
		_, _ = s.NoteLocalSigninFailure(ctx, tenantA, store.LocalScopeClaimGlobal, "", now, window, limit)
	}
	if until, _ := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeClaimGlobal, "", now); until.IsZero() {
		t.Fatal("the global counter did not block")
	}
	// After the window the block is gone and counting starts over.
	later := now.Add(window + time.Second)
	if until, _ := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeClaimSource, "10.0.0.1", later); !until.IsZero() {
		t.Fatal("the block outlived its window")
	}
	if until, _ := s.NoteLocalSigninFailure(ctx, tenantA, store.LocalScopeClaimSource, "10.0.0.1", later, window, limit); !until.IsZero() {
		t.Fatal("the first failure of a new window blocked")
	}
}

func TestLocalSigninFailureSummaryHasOneWinnerPerInterval(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	if _, _, due, err := s.TakeLocalSigninFailureSummary(ctx, tenantA, store.LocalScopeSummaryClaim, now, time.Hour); err != nil || due {
		t.Fatalf("first failure due=%v err=%v", due, err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners, total := 0, 0
	at := now.Add(time.Hour + time.Second)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, _, due, err := s.TakeLocalSigninFailureSummary(ctx, tenantA, store.LocalScopeSummaryClaim, at, time.Hour)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if due {
				winners++
				total = n
			}
		}()
	}
	wg.Wait()
	if winners != 1 || total < 2 {
		t.Fatalf("winners=%d count=%d, want one winner reporting the accumulated failures", winners, total)
	}
}

func TestLocalCredentialsAreTenantIsolated(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantA, "alice", "$argon2id$stub", nil, "digest", now)
	}); err != nil {
		t.Fatal(err)
	}
	if c, ok, err := s.LocalCredentialFor(ctx, tenantA, "alice"); err != nil || !ok || c.Hash != "$argon2id$stub" {
		t.Fatalf("A reads its own credential: %+v %v %v", c, ok, err)
	}
	if _, ok, err := s.LocalCredentialFor(ctx, tenantB, "alice"); err != nil || ok {
		t.Fatalf("B reads A's credential: ok=%v err=%v", ok, err)
	}
	// A direct cross-tenant SELECT and a cross-tenant write both fail under RLS.
	err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM local_credentials`).Scan(&n); err != nil || n != 0 {
			t.Errorf("B sees %d credentials (%v)", n, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM local_signin_attempts`).Scan(&n); err != nil || n != 0 {
			t.Errorf("B sees %d attempt rows (%v)", n, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// B's context cannot write a row that names A (the policy's WITH CHECK).
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO local_credentials (tenant_id, subject_ref, hash, set_at) VALUES ($1, 'x', 'h', now())`, tenantA)
		return err
	}); err == nil {
		t.Error("B wrote a credential row for A")
	}
	// Local sign-in belongs to the first-registered tenant, whichever tenants
	// exist: it is tenantA only if tenantA holds the credential and is first.
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || !ok || id != tenantA {
		t.Fatalf("LocalSignInTenant with two tenants = %q %v %v, want the first tenant (A)", id, ok, err)
	}
	// A credential in a later tenant never makes it the sign-in tenant: local
	// sign-in does not cross tenants.
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantB, "bob", "$argon2id$stub-b", nil, "digest", now)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalCredentialRemovedTx(ctx, tx, tenantA, "alice") }); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || ok {
		t.Fatalf("LocalSignInTenant with a credential only in the second tenant = %q %v %v, want not ok", id, ok, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantA, "alice", "$argon2id$stub", nil, "digest", now)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalCredentialRemovedTx(ctx, tx, tenantA, "alice") }); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.LocalCredentialFor(ctx, tenantA, "alice"); ok {
		t.Fatal("a removed credential is still readable")
	}
}

func TestLocalVerificationBackoffIsPerAccountAndNetwork(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	const account = "acct-pair"
	attacker, admin := account+"|203.0.113.7", account+"|198.51.100.9"
	begin := func(pair string, at time.Time) bool {
		t.Helper()
		real, err := s.BeginLocalVerification(ctx, tenantA, account, pair, at, 10*time.Second, time.Minute, 20)
		if err != nil {
			t.Fatal(err)
		}
		return real
	}
	// The attacker's network fails until it is in backoff.
	for i := 0; i < store.LocalFreeFailures+1; i++ {
		if !begin(attacker, now) {
			t.Fatalf("attempt %d of the attacker's network was held back too early", i+1)
		}
		if err := s.FinishLocalVerification(ctx, tenantA, account, attacker, false, now, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if begin(attacker, now) {
		t.Fatal("the attacker's network is in backoff yet may verify the real credential")
	}
	// A network with no failures of its own is never held back, and success forgets its pair.
	if !begin(admin, now) {
		t.Fatal("a clean network was refused because another network failed")
	}
	if err := s.FinishLocalVerification(ctx, tenantA, account, admin, true, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	// The first LocalFreeFailures of a network cost no wait.
	other := account + "|192.0.2.1"
	for i := 0; i < store.LocalFreeFailures; i++ {
		if !begin(other, now) {
			t.Fatalf("free failure %d was held back", i+1)
		}
		if err := s.FinishLocalVerification(ctx, tenantA, account, other, false, now, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if !begin(other, now) {
		t.Fatal("the failure after the free ones was held back before it was made")
	}
	// The attacker's backoff ends by itself (a delay, never a lock).
	if !begin(attacker, now.Add(store.LocalBackoffCap+time.Second)) {
		t.Fatal("backoff did not end")
	}
	// Reset clears every counter of the account, networks included.
	if err := s.ClearLocalAccountState(ctx, tenantA, account); err != nil {
		t.Fatal(err)
	}
	if !begin(attacker, now) {
		t.Fatal("reset left the attacker's backoff in place")
	}
}

func TestLocalVerificationReservationIsAtomic(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	var wg sync.WaitGroup
	var mu sync.Mutex
	real := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.BeginLocalVerification(ctx, tenantA, "acct-atomic", "acct-atomic|203.0.113.7", now, 10*time.Second, time.Minute, 20)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				mu.Lock()
				real++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if real != 1 {
		t.Fatalf("%d parallel requests of one network verified the real credential, want exactly 1", real)
	}
}

func TestLocalVerificationAccountBudgetOnlySlowsNetworksThatAlreadyFailed(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	// 25 networks fail once each: the account's shared window is over its budget.
	for i := 0; i < 25; i++ {
		pair := "acct-budget|net" + string(rune('a'+i))
		if _, err := s.BeginLocalVerification(ctx, tenantA, "acct-budget", pair, now, time.Second, time.Minute, 20); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishLocalVerification(ctx, tenantA, "acct-budget", pair, false, now, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := s.BeginLocalVerification(ctx, tenantA, "acct-budget", "acct-budget|neta", now, time.Second, time.Minute, 20); ok {
		t.Fatal("a network that already failed verified the real credential over the account budget")
	}
	if ok, _ := s.BeginLocalVerification(ctx, tenantA, "acct-budget", "acct-budget|brand-new", now, time.Second, time.Minute, 20); !ok {
		t.Fatal("a network with no failures was refused by the account budget")
	}
	if ok, _ := s.BeginLocalVerification(ctx, tenantA, "acct-budget", "acct-budget|neta", now.Add(2*time.Minute), time.Second, time.Minute, 20); !ok {
		t.Fatal("the account budget never reopened")
	}
}
