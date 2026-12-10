// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestACMENonceMintShrinksLimitInOneBatch(t *testing.T) {
	ctx := t.Context()
	base := newStore(t)
	seedTwoTenants(t, base)
	until := time.Now().Add(time.Hour)
	for _, digest := range []string{"c", "a", "d", "b"} {
		if err := base.MintACMENonce(ctx, tenantA, digest, until, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := base.MintACMENonce(ctx, tenantB, "a", until, 1); err != nil {
		t.Fatal(err)
	}

	tracer := new(setupTracer)
	writer, err := store.Open(ctx, testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	tracer.take()
	if err := writer.MintACMENonce(ctx, tenantA, "new", until.Add(time.Minute), 3); err != nil {
		t.Fatal(err)
	}
	sent := tracer.take()
	// The lock and writes share one trip between tenant setup and commit.
	// Each extra exchange holds up every other mint waiting for this tenant.
	if len(sent) > 3 {
		t.Errorf("mint sent %d database messages, want at most three", len(sent))
	}
	for _, tc := range []struct {
		tenant string
		digest string
		live   bool
	}{
		{tenantA, "a", false}, {tenantA, "b", false},
		{tenantA, "c", true}, {tenantA, "d", true}, {tenantA, "new", true},
		{tenantB, "a", true},
	} {
		got, err := base.RedeemACMENonce(ctx, tc.tenant, tc.digest)
		if err != nil || got != tc.live {
			t.Errorf("redeem %s/%s = %v, %v, want %v", tc.tenant, tc.digest, got, err, tc.live)
		}
	}
}
