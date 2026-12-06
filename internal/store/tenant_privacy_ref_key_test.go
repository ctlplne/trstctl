// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// N0220: a tenant's reference-key salt is created once, read back by every
// replica, kept apart per tenant by row security, and deleted with the tenant.
func TestN0220TenantPrivacyRefKeyIsCreatedOnceAndIsolated(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tenant, other := newPrivacyRefTenant(t), newPrivacyRefTenant(t)
	salt := func(b byte) []byte { return bytes.Repeat([]byte{b}, store.PrivacyRefSaltSize) }

	if _, err := s.EnsureTenantPrivacyRefKey(ctx, tenant, []byte("short")); err == nil {
		t.Fatal("a short salt candidate was accepted")
	}
	if _, err := s.EnsureTenantPrivacyRefKey(ctx, "", salt(1)); err == nil {
		t.Fatal("a key with no tenant was accepted")
	}
	first, err := s.EnsureTenantPrivacyRefKey(ctx, tenant, salt(1))
	if err != nil {
		t.Fatal(err)
	}
	if first.Scheme != store.PrivacyRefSchemeKeyed || !bytes.Equal(first.Salt, salt(1)) {
		t.Fatalf("first key = %+v", first)
	}
	again, err := s.EnsureTenantPrivacyRefKey(ctx, tenant, salt(2))
	if err != nil || !bytes.Equal(again.Salt, salt(1)) {
		t.Fatalf("a later candidate replaced the salt: %+v err=%v", again, err)
	}

	// Replicas racing for a new tenant all end on one salt.
	racing := newPrivacyRefTenant(t)
	var wg sync.WaitGroup
	got := make([][]byte, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			row, err := s.EnsureTenantPrivacyRefKey(ctx, racing, salt(byte(10+i))) // #nosec G115 -- small loop index in a test fixture (CWE-190)
			if err == nil {
				got[i] = row.Salt
			}
		}()
	}
	wg.Wait()
	for i := range got {
		if len(got[i]) != store.PrivacyRefSaltSize || !bytes.Equal(got[i], got[0]) {
			t.Fatalf("racing replicas disagree on the salt: %x vs %x", got[i], got[0])
		}
	}

	// Row security: one tenant's scope cannot read another tenant's salt.
	if _, err := s.EnsureTenantPrivacyRefKey(ctx, other, salt(3)); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, other, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_privacy_ref_keys WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Fatalf("tenant %s read %d key row(s) of tenant %s", other, n, tenant)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// No UPDATE grant: a salt is never changed in place.
	if err := s.WithTenant(ctx, other, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenant_privacy_ref_keys SET salt = $1 WHERE tenant_id = $2`, salt(9), other)
		return err
	}); err == nil {
		t.Fatal("the application role changed a salt in place")
	}
	if kept, err := s.EnsureTenantPrivacyRefKey(ctx, other, salt(5)); err != nil || !bytes.Equal(kept.Salt, salt(3)) {
		t.Fatalf("salt after a refused update = %+v err=%v", kept, err)
	}

	// A tenant registered before keyed references carries scheme 1 and no salt.
	legacy := newPrivacyRefTenant(t)
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO tenant_privacy_ref_keys (tenant_id, scheme) VALUES ($1, 1)`, legacy); err != nil {
		t.Fatal(err)
	}
	row, err := s.EnsureTenantPrivacyRefKey(ctx, legacy, salt(4))
	if err != nil || row.Scheme != store.PrivacyRefSchemeLegacy || len(row.Salt) != 0 {
		t.Fatalf("legacy tenant key = %+v err=%v", row, err)
	}
	// The table is part of the tenant erase, which is what destroys the key.
	listed := false
	for _, table := range store.TenantScopedTables {
		listed = listed || table == "tenant_privacy_ref_keys"
	}
	if !listed {
		t.Fatal("tenant offboarding does not delete the reference-key salt")
	}
}

func newPrivacyRefTenant(t *testing.T) string {
	t.Helper()
	raw, err := crypto.RandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	raw[6], raw[8] = raw[6]&0x0f|0x40, raw[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}
