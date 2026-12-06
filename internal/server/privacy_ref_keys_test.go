// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// N0220: a tenant's reference key needs both the salt in the database and the
// deployment key file. The same pair gives the same key on every replica and
// after a restart; a different key file, or a different tenant, gives another.
func TestN0220ReferenceKeyNeedsTheSaltAndTheDeploymentKey(t *testing.T) {
	st := newServerTestStore(t)
	kek := func(b byte) *seal.LocalKEK {
		t.Helper()
		k, err := seal.NewLocalKEK(bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	deployment, otherDeployment := kek(1), kek(2)
	tenant, otherTenant := uuid.NewString(), uuid.NewString()

	first, err := loadPrivacyRefKey(st, deployment, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if first.Legacy || len(first.Secret) != privacyref.KeySize {
		t.Fatalf("new tenant key = legacy %v, %d bytes", first.Legacy, len(first.Secret))
	}
	again, err := loadPrivacyRefKey(st, deployment, tenant)
	if err != nil || !bytes.Equal(again.Secret, first.Secret) {
		t.Fatalf("a second read (another replica, a restart) gave a different key: err=%v", err)
	}
	// The salt alone is not the key, and is not enough without the key file.
	row, err := st.EnsureTenantPrivacyRefKey(context.Background(), tenant, bytes.Repeat([]byte{7}, store.PrivacyRefSaltSize))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(row.Salt, first.Secret) {
		t.Fatal("the database holds the key itself")
	}
	foreign, err := loadPrivacyRefKey(st, otherDeployment, tenant)
	if err != nil || bytes.Equal(foreign.Secret, first.Secret) {
		t.Fatalf("a different deployment key file derived the same key: err=%v", err)
	}
	neighbor, err := loadPrivacyRefKey(st, deployment, otherTenant)
	if err != nil || bytes.Equal(neighbor.Secret, first.Secret) {
		t.Fatalf("two tenants share one key: err=%v", err)
	}

	// A tenant registered before keyed references stays on the unkeyed scheme.
	legacy := uuid.NewString()
	if _, err := st.SystemPool().Exec(context.Background(),
		`INSERT INTO tenant_privacy_ref_keys (tenant_id, scheme) VALUES ($1, 1)`, legacy); err != nil {
		t.Fatal(err)
	}
	old, err := loadPrivacyRefKey(st, deployment, legacy)
	if err != nil || !old.Legacy || len(old.Secret) != 0 {
		t.Fatalf("legacy tenant key = %+v err=%v", old, err)
	}

	// Offboarding deletes the salt: the old key cannot be derived again.
	if _, err := st.SystemPool().Exec(context.Background(),
		`DELETE FROM tenant_privacy_ref_keys WHERE tenant_id = $1`, tenant); err != nil {
		t.Fatal(err)
	}
	reborn, err := loadPrivacyRefKey(st, deployment, tenant)
	if err != nil || bytes.Equal(reborn.Secret, first.Secret) {
		t.Fatalf("the key survived the deletion of its salt: err=%v", err)
	}
}
