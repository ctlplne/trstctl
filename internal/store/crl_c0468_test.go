// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestFirstIssuanceUsesSameCRLGenerationLockAsAnotherReplica(t *testing.T) {
	worker := newStore(t)
	peer := openHistoryRewritePeer(t)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	const identityID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const caID = "46800000-0000-4000-8000-000000000001"
	err := worker.WithIdentityIssuanceFence(ctx, tenantA, identityID, func(fenced context.Context) error {
		return worker.WithCRLGenerationLock(fenced, tenantA, caID, func(context.Context) error {
			wait, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer cancel()
			refuse := func(context.Context) error {
				t.Error("second generator entered the same tenant and CA")
				return nil
			}
			if err := peer.WithCRLGenerationLock(wait, tenantA, caID, refuse); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("concurrent generation returned %v", err)
			}
			if err := worker.WithCRLGenerationLock(fenced, tenantB, caID, refuse); err == nil {
				t.Fatal("issuer used its session for a different tenant")
			}
			return peer.WithCRLGenerationLock(ctx, tenantB, caID, func(context.Context) error { return nil })
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.WithCRLGenerationLock(ctx, tenantA, caID, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("another replica could not generate the next CRL: %v", err)
	}
}

// C0468: a different CRL at an already published number never replaces it,
// the identical one replays cleanly, and the generation lock admits one holder
// per (tenant, CA).
func TestC0468CRLNumberIsNotOverwrittenAndGenerationIsSerialized(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	const caID = "46800000-0000-4000-8000-000000000001"
	at := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	mk := func(der byte) store.CRL {
		return store.CRL{TenantID: tenantA, CAID: caID, Number: 5, DER: []byte{der},
			ThisUpdate: at, NextUpdate: at.Add(time.Hour), CreatedAt: at, RevokedCount: 1}
	}
	if err := s.InsertCRL(ctx, mk(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCRL(ctx, mk(1)); err != nil {
		t.Fatalf("replay of the same CRL: %v", err)
	}
	if err := s.InsertCRL(ctx, mk(2)); err != nil {
		t.Fatalf("a different CRL at the same number must not fail the projection: %v", err)
	}
	got, found, err := s.LatestCRL(ctx, tenantA, caID)
	if err != nil || !found || !bytes.Equal(got.DER, []byte{1}) {
		t.Fatalf("CRL 5 = %v found=%v err=%v, want the first one kept", got.DER, found, err)
	}

	var mu sync.Mutex
	inside, maxInside := 0, 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.WithCRLGenerationLock(ctx, tenantA, caID, func(context.Context) error {
				mu.Lock()
				inside++
				maxInside = max(maxInside, inside)
				mu.Unlock()
				time.Sleep(50 * time.Millisecond)
				mu.Lock()
				inside--
				mu.Unlock()
				return nil
			})
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("%d generators held the CA's lock at once", maxInside)
	}
}
