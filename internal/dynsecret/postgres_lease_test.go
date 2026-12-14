// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

func TestPostgresRenewalComparesExactGrant(t *testing.T) {
	ctx := t.Context()
	dsn, stop := startDynsecretPostgres(t)
	defer stop()
	b, err := NewPostgresBackend(PostgresConfig{DSN: []byte(dsn), Database: "postgres", Schema: "public", UsernamePrefix: "grant_test"})
	if err != nil {
		t.Fatal("cannot open test database")
	}
	defer b.Close()
	at := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Microsecond)
	req := GenerateRequest{
		Role: "readonly", LeaseID: "test-lease", TenantEpoch: "epoch",
		PrincipalSuffix: "0123456789abcdef", TTL: 5 * time.Minute, LeaseExpiresAt: at,
	}
	ref, data, err := b.CreateCredential(ctx, req)
	secret.Wipe(data)
	if err != nil {
		t.Fatal("cannot create test grant")
	}
	defer func() {
		if err := b.Revoke(ctx, ref); err != nil {
			t.Error("test role cleanup failed")
		}
	}()
	next := at.Add(time.Minute)
	wrong := req
	wrong.PrincipalSuffix = "0123456789abcdee"
	if err := b.RenewLeaseDeadline(ctx, wrong, ref, at, next); err == nil {
		t.Fatal("renewed a different lease")
	}
	if err := b.RenewLeaseDeadline(ctx, req, ref, at, next); err != nil {
		t.Fatalf("first renewal: %v", err)
	}
	if err := b.RenewLeaseDeadline(ctx, req, ref, at, next); err != nil {
		t.Fatalf("same grant after a lost commit reply: %v", err)
	}
	if err := b.RenewLeaseDeadline(ctx, req, ref, at, next.Add(time.Minute)); err == nil {
		t.Fatal("a competing request replaced a newer grant")
	}
	if err := b.RenewLeaseDeadline(ctx, req, ref, next, next.Add(time.Minute)); err != nil {
		t.Fatalf("valid follow-up renewal: %v", err)
	}
	if err := b.RenewLeaseDeadline(ctx, req, ref, at, next); err == nil {
		t.Fatal("stale delivery rolled a later renewal back")
	}
}
