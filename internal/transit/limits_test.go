// SPDX-License-Identifier: BUSL-1.1

package transit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/transit"
)

func TestTransitKeyringBoundsNamesKeysAndVersions(t *testing.T) {
	ctx := context.Background()
	ring := transit.New("11111111-1111-1111-1111-111111111111", nil)
	if err := ring.CreateKey(ctx, strings.Repeat("a", 129), transit.KindAEAD); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("long key name: %v", err)
	}
	for _, name := range []string{"/start", "a b", "a\x00b", "é"} {
		if err := ring.CreateKey(ctx, name, transit.KindAEAD); !errors.Is(err, transit.ErrKeyringLimit) {
			t.Fatalf("invalid key name %q: %v", name, err)
		}
	}
	for i := 0; i < 64; i++ {
		if err := ring.CreateKey(ctx, fmt.Sprintf("key-%02d", i), transit.KindAEAD); err != nil {
			t.Fatal(err)
		}
	}
	if err := ring.CreateKey(ctx, "another-key", transit.KindAEAD); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("key count limit: %v", err)
	}
	if len(ring.ListKeys()) != 64 {
		t.Fatalf("key count changed after refusal: %d", len(ring.ListKeys()))
	}
	for i := 1; i < 32; i++ {
		if _, err := ring.Rotate(ctx, "key-00"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ring.Rotate(ctx, "key-00"); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("version limit: %v", err)
	}
	_, versions, err := ring.ListKeyVersions("key-00")
	if err != nil || len(versions) != 32 {
		t.Fatalf("retained versions = %d, %v", len(versions), err)
	}
}

func TestTransitSharedLoadChecksStoredRingBeforeKeyMaterialRestore(t *testing.T) {
	ctx := context.Background()
	store := newMemKeyringStore()
	sealer := newKEKSealer(t)
	keys := map[string]any{}
	for i := 0; i < 65; i++ {
		keys[fmt.Sprintf("key-%02d", i)] = map[string]any{"kind": "aead", "latest": 1}
	}
	plaintext, err := json.Marshal(map[string]any{
		"format": "trstctl.transit.tenant-keyring.v1", "tenant_id": tenantA, "keys": keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealer.SealTenantKeyring(ctx, tenantA, plaintext, []byte("trstctl.transit.tenant-keyring.v1|"+tenantA))
	if err != nil {
		t.Fatal(err)
	}
	store.rows[tenantA] = sealed
	store.revs[tenantA] = 1
	svc := sharedReplica(t, store, sealer)
	if _, err := svc.ListKeys(ctx, tenantA); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("stored ring limit: %v", err)
	}
	if _, err := svc.CreateKey(ctx, "22222222-2222-4222-8222-222222222222", "independent", transit.KindAEAD); err != nil {
		t.Fatalf("another tenant was blocked: %v", err)
	}
}
