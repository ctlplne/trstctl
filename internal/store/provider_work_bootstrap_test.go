// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// An enrollment token made in a provider's work session ends with the session at the latest, and
// at once when the session is ended.
func TestEnrollmentTokenOfAWorkSessionEndsWithIt(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "00430000-0000-4000-8b01-000000000000"
	seedTenant(t, s, tenant)
	ends := time.Now().Add(10 * time.Minute)
	bound := store.WithProviderWorkBound(ctx, store.ProviderWorkBound{ID: "work-1", Until: ends})
	mint := func(c context.Context, hash string) store.BootstrapTokenRecord {
		rec, err := s.CreateBootstrapToken(c, store.BootstrapTokenRecord{TenantID: tenant, TokenHash: strings.Repeat(hash, 64),
			ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	in, own := mint(bound, "a"), mint(ctx, "b")
	if in.ExpiresAt.After(ends) || in.ProviderWorkID != "work-1" || own.ProviderWorkID != "" || !own.ExpiresAt.After(ends) {
		t.Fatalf("token of the session = %v %q, the customer's own = %v", in.ExpiresAt, in.ProviderWorkID, own.ExpiresAt)
	}
	if err := s.ExpireProviderWorkBootstrapTokens(ctx, tenant, "work-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemBootstrapToken(ctx, in.TokenHash); !store.IsNotFound(err) {
		t.Fatalf("a token of an ended session was redeemed: %v", err)
	}
	if _, err := s.RedeemBootstrapToken(ctx, own.TokenHash); err != nil {
		t.Fatalf("the customer's own token stopped too: %v", err)
	}
}
