// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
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
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantA, "alice", store.LocalCredential{SourceSchema: 1, Hash: "$argon2id$stub", ChangeDigest: "digest", SetAt: now})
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
	claim := func(tenant string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyInstallClaimedTx(ctx, tx, tenant, "00000000-0000-0000-0000-000000000001", "alice", "digest", now)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Local sign-in belongs to the tenant that owns the install claim, not to the
	// one registered first or last: with no claim there is none, even with a credential.
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || ok {
		t.Fatalf("LocalSignInTenant before any claim = %q %v %v, want not ok", id, ok, err)
	}
	claim(tenantA)
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || !ok || id != tenantA {
		t.Fatalf("LocalSignInTenant with two tenants = %q %v %v, want the claimed tenant (A)", id, ok, err)
	}
	// A credential in a later, unclaimed tenant never makes it the sign-in tenant:
	// local sign-in does not cross tenants.
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantB, "bob", store.LocalCredential{SourceSchema: 1, Hash: "$argon2id$stub-b", ChangeDigest: "digest", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalCredentialRemovedTx(ctx, tx, tenantA, "alice") }); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || ok {
		t.Fatalf("LocalSignInTenant with a credential only in the unclaimed second tenant = %q %v %v, want not ok", id, ok, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyLocalCredentialSetTx(ctx, tx, tenantA, "alice", store.LocalCredential{SourceSchema: 1, Hash: "$argon2id$stub", ChangeDigest: "digest", SetAt: now})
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
		real, err := s.BeginLocalVerification(ctx, tenantA, account, pair, false, at, 10*time.Second, time.Hour, 10)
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
		if err := s.FinishLocalVerification(ctx, tenantA, account, attacker, false, store.LocalVerifyFailed, now); err != nil {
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
	if err := s.FinishLocalVerification(ctx, tenantA, account, admin, false, store.LocalVerifySucceeded, now); err != nil {
		t.Fatal(err)
	}
	// The first LocalFreeFailures of a network cost no wait.
	other := account + "|192.0.2.1"
	for i := 0; i < store.LocalFreeFailures; i++ {
		if !begin(other, now) {
			t.Fatalf("free failure %d was held back", i+1)
		}
		if err := s.FinishLocalVerification(ctx, tenantA, account, other, false, store.LocalVerifyFailed, now); err != nil {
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
			ok, err := s.BeginLocalVerification(ctx, tenantA, "acct-atomic", "acct-atomic|203.0.113.7", true, now, 10*time.Second, time.Hour, 10)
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

// Every cookieless attempt of one account, from any network, spends one unit of
// one shared budget; a device holder neither spends nor consults it.
func TestLocalVerificationCookielessBudgetIsSharedAcrossNetworksAndSparesDevices(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	const acct = "acct-budget"
	begin := func(pair string, cookieless bool, at time.Time) bool {
		t.Helper()
		ok, err := s.BeginLocalVerification(ctx, tenantA, acct, pair, cookieless, at, time.Second, time.Hour, 10)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// 300 fresh networks: only the budget's 10 verify for real.
	real := 0
	for i := 0; i < 300; i++ {
		if begin(fmt.Sprintf("%s|n|net-%d", acct, i), true, now) {
			real++
			if err := s.FinishLocalVerification(ctx, tenantA, acct, fmt.Sprintf("%s|n|net-%d", acct, i), true, store.LocalVerifyFailed, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	if real != 10 {
		t.Fatalf("%d of 300 fresh networks verified the real credential, want exactly the budget of 10", real)
	}
	// A device holder is not refused, however many cookieless attempts failed.
	if !begin(acct+"|d|device-1", false, now) {
		t.Fatal("a device holder was refused because of the cookieless budget")
	}
	// A device holder's own backoff still applies.
	for i := 0; i < store.LocalFreeFailures+1; i++ {
		if err := s.FinishLocalVerification(ctx, tenantA, acct, acct+"|d|device-1", false, store.LocalVerifyFailed, now); err != nil {
			t.Fatal(err)
		}
	}
	if begin(acct+"|d|device-1", false, now.Add(2*time.Second)) {
		t.Fatal("a device in backoff verified the real credential")
	}
	// An abandoned cookieless attempt gives its unit back.
	if begin(acct+"|n|late", true, now) {
		t.Fatal("the budget is spent yet a new network verified")
	}
	// The window ends by itself: a delay, never a lock.
	later := now.Add(time.Hour + time.Second)
	if !begin(acct+"|n|late", true, later) {
		t.Fatal("the cookieless budget never reopened")
	}
	if err := s.FinishLocalVerification(ctx, tenantA, acct, acct+"|n|late", true, store.LocalVerifyAbandoned, later); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if !begin(fmt.Sprintf("%s|n|again-%d", acct, i), true, later) {
			t.Fatalf("attempt %d of the new window was refused though an abandoned unit was refunded", i)
		}
	}
	if !begin(acct+"|n|last", true, later) {
		t.Fatal("the refunded unit was not given back")
	}
	if begin(acct+"|n|over", true, later) {
		t.Fatal("more than the budget verified in one window")
	}
	// Reset clears the account's budget and every pair, and only this account's.
	if err := s.ClearLocalAccountState(ctx, tenantA, acct); err != nil {
		t.Fatal(err)
	}
	if !begin(acct+"|n|after-reset", true, later) {
		t.Fatal("reset left the cookieless budget spent")
	}
}

func TestLocalClearAccountStateLeavesOtherThrottlesAlone(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := s.NoteLocalSigninFailure(ctx, tenantA, store.LocalScopeLoginSource, "203.0.113.9", now, time.Minute, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearLocalAccountState(ctx, tenantA, "acct-other"); err != nil {
		t.Fatal(err)
	}
	if until, err := s.LocalSigninBlockedUntil(ctx, tenantA, store.LocalScopeLoginSource, "203.0.113.9", now); err != nil || !until.After(now) {
		t.Fatalf("clearing an account cleared a per-network sign-in throttle (%v, %v)", until, err)
	}
}

// The sign-in tenant is the one that owns the install claim, whatever the order
// the tenants were registered or their events were written in.
func TestLocalSignInTenantIsTheClaimedTenantNotTheEarliestRegistered(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s) // A registers first, B second
	now := time.Now().UTC().Truncate(time.Second)
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyLocalCredentialSetTx(ctx, tx, tenant, "admin", store.LocalCredential{SourceSchema: 1, Hash: "$argon2id$stub", ChangeDigest: "digest", SetAt: now})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		return s.ApplyInstallClaimedTx(ctx, tx, tenantB, "00000000-0000-0000-0000-000000000002", "admin", "digest", now)
	}); err != nil {
		t.Fatal(err)
	}
	// Imported historical tenants can all sort before the claimed tenant.
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO tenants(tenant_id,name,created_at)
 SELECT ('a0000000-0000-4000-8000-'||lpad(i::text,12,'0'))::uuid,'imported',timestamptz '2000-01-01'
 FROM generate_series(1,257) i`); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || !ok || id != tenantB {
		t.Fatalf("LocalSignInTenant = %q %v %v, want the tenant that owns the claim (B), though A registered first", id, ok, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyInstallClaimedTx(ctx, tx, tenantA, "00000000-0000-0000-0000-000000000001", "admin", "other-claim", now)
	}); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.LocalSignInTenant(ctx); err != nil || ok || id != "" {
		t.Fatalf("two pooled installation claims = (%q, %v, %v), want no authority", id, ok, err)
	}
}
