// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"strings"
	"testing"
)

// N0284: a rotation that is not yet saved must not mint ciphertext, so a
// rolled-back save never leaves output under a discarded version.
func TestN0284StagedRotationIsNotUsedUntilSaved(t *testing.T) {
	ctx := context.Background()
	k := New("11111111-1111-4111-8111-111111111111", nil)
	t.Cleanup(k.Destroy)
	if err := k.CreateKey(ctx, "orders", KindAEAD); err != nil {
		t.Fatal(err)
	}
	version, err := k.rotateStaged(ctx, "orders")
	if err != nil || version != 2 {
		t.Fatalf("rotateStaged = %d, %v", version, err)
	}
	ct, err := k.Encrypt(ctx, "orders", []byte("data"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "trv:1:") {
		t.Fatalf("encrypt used the unsaved version: %s", ct)
	}
	k.discardUnpersistedVersion("orders", version)
	if pt, err := k.Decrypt(ctx, "orders", ct, nil); err != nil || string(pt) != "data" {
		t.Fatalf("decrypt after rollback = %q, %v", pt, err)
	}
	if _, err := k.rotateStaged(ctx, "orders"); err != nil {
		t.Fatal(err)
	}
	k.commitPending()
	ct, err = k.Encrypt(ctx, "orders", []byte("data"), nil)
	if err != nil || !strings.HasPrefix(ct, "trv:2:") {
		t.Fatalf("encrypt after commit = %q, %v", ct, err)
	}
	if err := k.createKeyStaged(ctx, "fresh", KindHMAC); err != nil {
		t.Fatal(err)
	}
	if _, err := k.HMAC(ctx, "fresh", []byte("x")); err == nil {
		t.Fatal("an unsaved new key produced a MAC")
	}
}
