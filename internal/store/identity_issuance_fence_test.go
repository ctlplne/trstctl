// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestIdentityIssuanceFenceAcrossReplicasAndProjectionPool(t *testing.T) {
	_ = newStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	open := func() *store.Store {
		t.Helper()
		s, err := store.Open(ctx, testDSN, store.WithPoolSizes(store.PoolSizes{Lock: 1}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	first, second := open(), open()
	const identityID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	var retained context.Context
	err := first.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(fenced context.Context) error {
		retained = fenced
		if !first.IdentityIssuanceFenceHeld(fenced, tenantA, identityID) || second.IdentityIssuanceFenceHeld(fenced, tenantA, identityID) {
			t.Fatal("fence context does not identify its owning store")
		}
		called := false
		busy := second.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(context.Context) error { called = true; return nil })
		if !errors.Is(busy, store.ErrIdentityIssuanceBusy) || called {
			t.Fatalf("replica entered held identity: called=%v err=%v", called, busy)
		}
		// Same identity UUID in another tenant and unrelated identities proceed.
		for _, key := range [][2]string{{tenantB, identityID}, {tenantA, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}} {
			if err := second.WithIdentityIssuanceFence(ctx, key[0], key[1], func(context.Context) error { return nil }); err != nil {
				return err
			}
		}
		// Only one lock connection exists. Reentrant same-identity commands and
		// nested projection must reuse it, while database work uses its own pool.
		return first.WithIdentityIssuanceFence(fenced, tenantA, identityID, func(nested context.Context) error {
			return first.WithProjectionLock(nested, func(projected context.Context) error {
				_, err := first.ProjectionCheckpoint(projected)
				return err
			})
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.IdentityIssuanceFenceHeld(retained, tenantA, identityID) {
		t.Fatal("returned callback retained signing authority")
	}
	if err := first.WithProjectionLock(retained, func(context.Context) error { t.Fatal("used released session"); return nil }); err == nil {
		t.Fatal("released context accepted")
	}
	if err := second.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("lock not released: %v", err)
	}
}

func TestIdentityIssuanceFenceReleasesAfterCancellation(t *testing.T) {
	s := newStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	const identityID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	err := s.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(fenced context.Context) error {
		if err := s.WithIdentityIssuanceFence(fenced, tenantB, identityID, func(context.Context) error { t.Fatal("nested foreign identity admitted"); return nil }); err == nil {
			t.Fatal("foreign nested fence accepted")
		}
		return s.WithProjectionLock(fenced, func(context.Context) error { cancel(); return ctx.Err() })
	})
	cancel()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	retry, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := s.WithIdentityIssuanceFence(retry, tenantA, identityID, func(fenced context.Context) error {
		return s.WithProjectionLock(fenced, func(context.Context) error { return nil })
	}); err != nil {
		t.Fatalf("canceled locks were retained: %v", err)
	}
}

// The signing worker holds its identity session throughout recording. A
// different replica's history rewrite must still exclude that recording.
func TestIssuancePrivacyBarrierKeepsRewriteAndTenantIsolation(t *testing.T) {
	worker := newStore(t)
	peer := openHistoryRewritePeer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const identityID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	var retained context.Context
	refuse := func(context.Context) error {
		t.Error("privacy recovery ran without a valid grant")
		return nil
	}
	err := worker.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(fenced context.Context) error {
		retained = fenced
		if err := worker.WithPrivacyRecoveryBarrier(fenced, tenantB, "different tenant", refuse); err == nil {
			t.Fatal("cross-tenant issuance fence accepted")
		}
		if err := peer.WithPrivacyRecoveryBarrier(fenced, tenantA, "different store", refuse); err == nil {
			t.Fatal("foreign store accepted the issuance fence")
		}
		err := store.NewHistoryRewriteCoordinator(peer).WithRewriteOperation(ctx, func(context.Context) error {
			limited := store.WithHistoryOperationWaitLimit(fenced, 100*time.Millisecond)
			err := worker.WithPrivacyRecoveryBarrier(limited, tenantA, "certificate recording", refuse)
			if !errors.Is(err, store.ErrPrivacyHistoryOperationActive) {
				t.Fatalf("recording during history rewrite returned %v", err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		entered := false
		err = worker.WithPrivacyRecoveryBarrier(fenced, tenantA, "certificate recording", func(context.Context) error {
			entered = true
			return nil
		})
		if err == nil && !entered {
			t.Fatal("recording did not resume after history rewrite")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.WithPrivacyRecoveryBarrier(retained, tenantA, "ended issuance", refuse); err == nil {
		t.Fatal("released issuance session accepted")
	}
}

// Losing the shared session invalidates both the identity and tenant grants.
// A fresh request can acquire both once the interrupted worker returns.
func TestIssuancePrivacyBarrierLostSessionEndsBothGrants(t *testing.T) {
	worker := newStore(t)
	peer := openHistoryRewritePeer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const identityID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	service, release, err := worker.BeginTenantService(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = worker.WithIdentityIssuanceFence(service, tenantA, identityID, func(fenced context.Context) error {
		return store.NewHistoryRewriteCoordinator(peer).WithRewriteOperation(ctx, func(context.Context) error {
			wait, stop := context.WithTimeout(fenced, 100*time.Millisecond)
			defer stop()
			err := worker.WithPrivacyRecoveryBarrier(wait, tenantA, "recording under rewrite", func(context.Context) error {
				t.Fatal("recording entered while history was being rewritten")
				return nil
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("interrupted history wait returned %v", err)
			}
			if worker.IdentityIssuanceFenceHeld(fenced, tenantA, identityID) {
				t.Fatal("closed session retained its identity grant")
			}
			if _, done, err := worker.BeginTenantService(service, tenantA); err == nil {
				done()
				t.Fatal("closed session retained its tenant grant")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.WithTenantServiceBarrier(ctx, tenantA, func(fresh context.Context) error {
		return peer.WithIdentityIssuanceFence(fresh, tenantA, identityID, func(context.Context) error { return nil })
	}); err != nil {
		t.Fatalf("another replica could not acquire the released grants: %v", err)
	}
}
