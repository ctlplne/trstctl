// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestVaultScratchStorageHasTenantAndTokenBounds(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	deadline := time.Now().Add(time.Hour)
	for i := 0; i < 32; i++ {
		if err := s.PutVaultCubbyhole(ctx, tenantA, "token-a", fmt.Sprintf("note/%d", i), []byte("sealed"), &deadline); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutVaultCubbyhole(ctx, tenantA, "token-a", "note/overflow", []byte("sealed"), &deadline); !errors.Is(err, store.ErrVaultScratchQuota) {
		t.Fatalf("token entry limit: %v", err)
	}
	if err := s.PutVaultCubbyhole(ctx, tenantB, "token-a", "note/independent", []byte("sealed"), &deadline); err != nil {
		t.Fatalf("other tenant was limited by tenant A: %v", err)
	}
	if err := s.PutVaultCubbyhole(ctx, tenantA, "token-a", "note/0", []byte("replacement"), &deadline); err != nil {
		t.Fatalf("replacement inside quota: %v", err)
	}
	if err := s.DeleteVaultCubbyhole(ctx, tenantA, "token-a", "note/0"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var writers sync.WaitGroup
	for i := 0; i < 2; i++ {
		writers.Add(1)
		go func(i int) {
			defer writers.Done()
			<-start
			results <- s.PutVaultCubbyhole(ctx, tenantA, "token-a", fmt.Sprintf("note/concurrent-%d", i), []byte("sealed"), &deadline)
		}(i)
	}
	close(start)
	writers.Wait()
	close(results)
	accepted, limited := 0, 0
	for err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, store.ErrVaultScratchQuota):
			limited++
		default:
			t.Fatalf("concurrent quota write: %v", err)
		}
	}
	if accepted != 1 || limited != 1 {
		t.Fatalf("concurrent quota results: accepted=%d limited=%d", accepted, limited)
	}
	for i := 0; i < 1024; i++ {
		if err := s.PutSecretShare(ctx, tenantA, fmt.Sprintf("share-%d", i), "share", []byte("sealed"), deadline); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutSecretShare(ctx, tenantA, "share-overflow", "share", []byte("sealed"), deadline); !errors.Is(err, store.ErrVaultScratchQuota) {
		t.Fatalf("tenant share limit: %v", err)
	}
	if err := s.PutSecretShare(ctx, tenantB, "share-independent", "share", []byte("sealed"), deadline); err != nil {
		t.Fatalf("other tenant share was limited by tenant A: %v", err)
	}
}

func TestVaultScratchExpiryAndTokenRetirementCleanup(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.PutSecretShare(ctx, tenant, "expired-"+tenant, "share", []byte("sealed"), now.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if removed, err := s.SweepExpiredVaultScratch(ctx, now, 1); err != nil || removed != 1 {
		t.Fatalf("first bounded sweep = %d, %v", removed, err)
	}
	if removed, err := s.SweepExpiredVaultScratch(ctx, now, 1); err != nil || removed != 1 {
		t.Fatalf("second bounded sweep = %d, %v", removed, err)
	}
	token, err := s.CreateAPIToken(ctx, store.APITokenRecord{TenantID: tenantA, TokenHash: "retired-token", Subject: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutVaultCubbyhole(ctx, tenantA, token.TokenHash, "note", []byte("sealed"), nil); err != nil {
		t.Fatal(err)
	}
	entry, err := s.GetVaultCubbyhole(ctx, tenantA, token.TokenHash, "note", now)
	if err != nil || entry.ExpiresAt == nil || entry.ExpiresAt.After(now.Add(24*time.Hour+time.Minute)) {
		t.Fatalf("unexpiring token scratch lifetime = %v, %v", entry.ExpiresAt, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyAPITokenRevokedTx(ctx, tx, tenantA, token.ID, "operator", "retired", now)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetVaultCubbyhole(ctx, tenantA, token.TokenHash, "note", now); !errors.Is(err, store.ErrVaultCubbyholeNotFound) {
		t.Fatalf("retired token scratch remains: %v", err)
	}
}
