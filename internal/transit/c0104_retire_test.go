// SPDX-License-Identifier: BUSL-1.1

package transit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/transit"
)

// C0104: a trim destroys a key's versions below the chosen one. Ciphertext
// under them no longer decrypts, signatures under them no longer verify, the
// versions listing starts at the new floor, and the retained-version limit
// counts only retained versions, so a trimmed key rotates again.
func TestC0104TrimDestroysOldVersionsAndFreesTheLimit(t *testing.T) {
	ctx := context.Background()
	svc := transit.NewService(nil)
	t.Cleanup(svc.Destroy)
	if _, err := svc.CreateKey(ctx, tenantA, "orders", transit.KindAEAD); err != nil {
		t.Fatal(err)
	}
	old, err := svc.Encrypt(ctx, tenantA, "orders", []byte("v1 secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 32; i++ {
		if _, err := svc.Rotate(ctx, tenantA, "orders"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Rotate(ctx, tenantA, "orders"); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("33rd retained version: %v", err)
	}
	current, err := svc.Encrypt(ctx, tenantA, "orders", []byte("v32 secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int{0, 1, 33} {
		if _, err := svc.TrimKey(ctx, tenantA, "orders", bad); !errors.Is(err, transit.ErrTrimRange) {
			t.Fatalf("trim to %d: %v", bad, err)
		}
	}
	info, err := svc.TrimKey(ctx, tenantA, "orders", 30)
	if err != nil || info.Version != 32 || info.MinAvailable != 30 {
		t.Fatalf("trim = %+v, %v", info, err)
	}
	if _, err := svc.Decrypt(ctx, tenantA, "orders", old, nil); err == nil || !strings.Contains(err.Error(), "trimmed") {
		t.Fatalf("a trimmed version still decrypts: %v", err)
	}
	if pt, err := svc.Decrypt(ctx, tenantA, "orders", current, nil); err != nil || string(pt) != "v32 secret" {
		t.Fatalf("a retained version stopped decrypting: %q %v", pt, err)
	}
	if _, err := svc.TrimKey(ctx, tenantA, "orders", 30); !errors.Is(err, transit.ErrTrimRange) {
		t.Fatalf("a repeated trim: %v", err)
	}
	_, versions, err := svc.ListKeyVersions(ctx, tenantA, "orders")
	if err != nil || len(versions) != 3 || versions[0].Version != 30 || !versions[2].Current {
		t.Fatalf("versions after trim = %+v, %v", versions, err)
	}
	for i := 0; i < 29; i++ {
		if _, err := svc.Rotate(ctx, tenantA, "orders"); err != nil {
			t.Fatalf("rotation %d after the trim: %v", i+1, err)
		}
	}
	if _, err := svc.Rotate(ctx, tenantA, "orders"); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("the limit stopped counting retained versions: %v", err)
	}

	if _, err := svc.CreateKey(ctx, tenantA, "release", transit.KindSign); err != nil {
		t.Fatal(err)
	}
	msg := []byte("artifact digest")
	sig, pub, err := svc.Sign(ctx, tenantA, "release", msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rotate(ctx, tenantA, "release"); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyNamed(ctx, tenantA, "release", msg, sig, pub); err != nil {
		t.Fatalf("a retained signing version did not verify: %v", err)
	}
	if _, err := svc.TrimKey(ctx, tenantA, "release", 2); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyNamed(ctx, tenantA, "release", msg, sig, pub); err == nil {
		t.Fatal("a trimmed signing version still verifies as the key's")
	}
}

// C0104: a delete destroys the whole key. Its ciphertext never decrypts
// again, even under a new key of the same name, and the freed slot lets the
// tenant create a key again at the key-count limit.
func TestC0104DeleteDestroysTheKeyAndFreesItsSlot(t *testing.T) {
	ctx := context.Background()
	svc := transit.NewService(nil)
	t.Cleanup(svc.Destroy)
	for i := 0; i < 64; i++ {
		if _, err := svc.CreateKey(ctx, tenantA, fmt.Sprintf("key-%02d", i), transit.KindAEAD); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.CreateKey(ctx, tenantA, "one-more", transit.KindAEAD); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("key-count limit: %v", err)
	}
	ct, err := svc.Encrypt(ctx, tenantA, "key-00", []byte("gone"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteKey(ctx, tenantA, "key-00"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteKey(ctx, tenantA, "key-00"); err == nil {
		t.Fatal("a second delete of the same key succeeded")
	}
	if _, err := svc.CreateKey(ctx, tenantA, "one-more", transit.KindAEAD); err != nil {
		t.Fatalf("the deleted key's slot was not freed: %v", err)
	}
	if _, err := svc.CreateKey(ctx, tenantA, "key-00", transit.KindAEAD); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("key-count limit after recreate: %v", err)
	}
	if err := svc.DeleteKey(ctx, tenantA, "one-more"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateKey(ctx, tenantA, "key-00", transit.KindAEAD); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decrypt(ctx, tenantA, "key-00", ct, nil); err == nil {
		t.Fatal("ciphertext of a deleted key decrypted under a new key of the same name")
	}
}

// C0104: on a shared keyring a trim and a delete saved by one replica hold on
// every replica, survive a restart, and record their facts in the event log
// after the save. A fact whose append failed stays with the keyring until the
// reconcile records it and prunes it.
func TestC0104SharedTrimAndDeleteHoldOnEveryReplicaAndRecordFacts(t *testing.T) {
	ctx := context.Background()
	store, sealer := newMemKeyringStore(), newKEKSealer(t)
	log := newMemFactLog()
	a, b := factReplica(t, store, sealer, log), factReplica(t, store, sealer, log)
	if _, err := a.CreateKey(ctx, tenantA, "orders", transit.KindAEAD); err != nil {
		t.Fatal(err)
	}
	old, err := a.Encrypt(ctx, tenantA, "orders", []byte("v1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := b.Rotate(ctx, tenantA, "orders"); err != nil {
			t.Fatal(err)
		}
	}
	if pt, err := b.Decrypt(ctx, tenantA, "orders", old, nil); err != nil || string(pt) != "v1" {
		t.Fatalf("before the trim: %q %v", pt, err)
	}
	if _, err := a.TrimKey(ctx, tenantA, "orders", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decrypt(ctx, tenantA, "orders", old, nil); err == nil {
		t.Fatal("another replica still decrypts a trimmed version")
	}
	restarted := factReplica(t, store, sealer, log)
	if _, err := restarted.Decrypt(ctx, tenantA, "orders", old, nil); err == nil {
		t.Fatal("a restarted replica decrypts a trimmed version")
	}
	if _, err := restarted.Encrypt(ctx, tenantA, "orders", []byte("v3"), nil); err != nil {
		t.Fatalf("the retained version stopped working: %v", err)
	}

	log.setFailing(true)
	if err := b.DeleteKey(ctx, tenantA, "orders"); err != nil {
		t.Fatalf("a delete failed because the fact append failed after the save: %v", err)
	}
	log.setFailing(false)
	if _, err := a.Encrypt(ctx, tenantA, "orders", []byte("x"), nil); err == nil {
		t.Fatal("another replica still uses a deleted key")
	}
	if err := restarted.ReconcileFacts(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	var trimmed, deleted bool
	for _, f := range log.recorded() {
		switch f.EventType() {
		case transit.EventKeyTrimmed:
			trimmed = f.Key == "orders" && f.Version == 3 && f.Action == transit.FactTrimmed
		case transit.EventKeyDeleted:
			deleted = f.Key == "orders" && f.Version == 3 && f.Action == transit.FactDeleted
		}
	}
	if !trimmed || !deleted {
		t.Fatalf("recorded facts = %+v", log.recorded())
	}
	var ring struct {
		Retired []json.RawMessage `json:"retired"`
	}
	sealed, _, _, _ := store.LoadTransitKeyring(ctx, tenantA)
	plaintext, err := sealer.OpenTenantKeyring(ctx, tenantA, sealed, []byte("trstctl.transit.tenant-keyring.v1|"+tenantA))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(plaintext, &ring); err != nil || len(ring.Retired) != 0 {
		t.Fatalf("recorded retirement facts were not pruned: %d %v", len(ring.Retired), err)
	}
}

// C0104: a keyring saved before the creation limits existed, with more
// retained versions than a key may now gain, still opens. Rotation stays
// refused until a trim brings the key back under the limit.
func TestC0104AKeyringSavedOverTheLimitsOpensAndCanBeTrimmedBack(t *testing.T) {
	ctx := context.Background()
	store, sealer := newMemKeyringStore(), newKEKSealer(t)
	aead := make([][]byte, 41)
	for v := 1; v <= 40; v++ {
		aead[v] = make([]byte, 32)
		aead[v][0] = byte(v)
	}
	plaintext, err := json.Marshal(map[string]any{
		"format": "trstctl.transit.tenant-keyring.v1", "tenant_id": tenantA,
		"keys": map[string]any{"legacy": map[string]any{"kind": "aead", "latest": 40, "aead": aead}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedRow, err := sealer.SealTenantKeyring(ctx, tenantA, plaintext, []byte("trstctl.transit.tenant-keyring.v1|"+tenantA))
	if err != nil {
		t.Fatal(err)
	}
	store.rows[tenantA], store.revs[tenantA] = sealedRow, 1
	svc := sharedReplica(t, store, sealer)
	keys, err := svc.ListKeys(ctx, tenantA)
	if err != nil || len(keys) != 1 || keys[0].Version != 40 {
		t.Fatalf("a keyring over the limits did not open: %+v %v", keys, err)
	}
	if _, err := svc.Rotate(ctx, tenantA, "legacy"); !errors.Is(err, transit.ErrKeyringLimit) {
		t.Fatalf("rotation over the limit: %v", err)
	}
	if _, err := svc.TrimKey(ctx, tenantA, "legacy", 30); err != nil {
		t.Fatal(err)
	}
	if info, err := svc.Rotate(ctx, tenantA, "legacy"); err != nil || info.Version != 41 {
		t.Fatalf("rotation after the trim = %+v, %v", info, err)
	}
}

// C0104: a stored key whose version slots disagree with its trim state is
// refused before any material is adopted.
func TestC0104AStoredTrimStateMustMatchItsSlots(t *testing.T) {
	ctx := context.Background()
	store, sealer := newMemKeyringStore(), newKEKSealer(t)
	key := make([]byte, 32)
	plaintext, err := json.Marshal(map[string]any{
		"format": "trstctl.transit.tenant-keyring.v1", "tenant_id": tenantA,
		"keys": map[string]any{"k": map[string]any{"kind": "aead", "latest": 2, "min_available": 2, "aead": [][]byte{nil, key, key}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedRow, err := sealer.SealTenantKeyring(ctx, tenantA, plaintext, []byte("trstctl.transit.tenant-keyring.v1|"+tenantA))
	if err != nil {
		t.Fatal(err)
	}
	store.rows[tenantA], store.revs[tenantA] = sealedRow, 1
	svc := sharedReplica(t, store, sealer)
	if _, err := svc.ListKeys(ctx, tenantA); err == nil {
		t.Fatal("a trimmed version that still holds material was adopted")
	}
}

// C0104: the file checkpoint keeps a trim, a delete and the facts awaiting
// recording across a restart.
func TestC0104FileCheckpointKeepsTrimAndDelete(t *testing.T) {
	ctx := context.Background()
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	kek, err := seal.NewLocalKEK(raw)
	secret.Wipe(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	dir := t.TempDir()
	st := transit.NewStore(dir, kek)
	svc := transit.NewService(nil)
	t.Cleanup(svc.Destroy)
	svc.SetPersist(func() error { return st.Save(svc) })
	if _, err := svc.CreateKey(ctx, tenantA, "orders", transit.KindAEAD); err != nil {
		t.Fatal(err)
	}
	old, err := svc.Encrypt(ctx, tenantA, "orders", []byte("v1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rotate(ctx, tenantA, "orders"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TrimKey(ctx, tenantA, "orders", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateKey(ctx, tenantA, "scratch", transit.KindHMAC); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteKey(ctx, tenantA, "scratch"); err != nil {
		t.Fatal(err)
	}
	restored := transit.NewService(nil)
	t.Cleanup(restored.Destroy)
	if err := st.Load(restored); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Decrypt(ctx, tenantA, "orders", old, nil); err == nil {
		t.Fatal("a trimmed version came back after a restart")
	}
	keys, err := restored.ListKeys(ctx, tenantA)
	if err != nil || len(keys) != 1 || keys[0].Name != "orders" || keys[0].MinAvailable != 2 {
		t.Fatalf("restored keys = %+v, %v", keys, err)
	}
}
