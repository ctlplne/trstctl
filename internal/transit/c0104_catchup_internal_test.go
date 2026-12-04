// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"testing"
)

// C0104: a replica that still holds a ring while another replica's save
// lands catches up to it: a key the stored keyring no longer holds is
// dropped, a key deleted and created again under its name is replaced, and
// versions the stored key trimmed are wiped here too.
func TestC0104CatchUpFollowsAnotherReplicasTrimAndDelete(t *testing.T) {
	ctx := context.Background()
	held := New("tenant", nil)
	stored := New("tenant", nil)
	if err := stored.CreateKey(ctx, "kept", KindAEAD); err != nil {
		t.Fatal(err)
	}
	if _, err := stored.Rotate(ctx, "kept"); err != nil {
		t.Fatal(err)
	}
	if err := stored.CreateKey(ctx, "deleted", KindHMAC); err != nil {
		t.Fatal(err)
	}
	if err := stored.CreateKey(ctx, "recreated", KindAEAD); err != nil {
		t.Fatal(err)
	}
	first, err := stored.export()
	if err != nil {
		t.Fatal(err)
	}
	if err := held.catchUp(first, nil); err != nil {
		t.Fatal(err)
	}
	oldRecreated, err := held.Encrypt(ctx, "recreated", []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}

	r, err := stored.trimStaged("kept", 2)
	if err != nil {
		t.Fatal(err)
	}
	r.commit()
	r, err = stored.deleteStaged("deleted")
	if err != nil {
		t.Fatal(err)
	}
	r.commit()
	r, err = stored.deleteStaged("recreated")
	if err != nil {
		t.Fatal(err)
	}
	r.commit()
	if err := stored.CreateKey(ctx, "recreated", KindAEAD); err != nil {
		t.Fatal(err)
	}
	second, err := stored.export()
	if err != nil {
		t.Fatal(err)
	}
	if err := held.catchUp(second, stored.retiredFacts()); err != nil {
		t.Fatal(err)
	}
	if _, ok := held.keys["deleted"]; ok {
		t.Fatal("a key another replica deleted is still held")
	}
	if nk := held.keys["kept"]; nk == nil || nk.floor() != 2 || nk.aead[1] != nil {
		t.Fatalf("another replica's trim was not applied: %+v", nk)
	}
	if _, err := held.Decrypt(ctx, "recreated", oldRecreated, nil); err == nil {
		t.Fatal("the held ring kept the deleted generation of a recreated key")
	}
	if len(held.retiredFacts()) != 3 {
		t.Fatalf("held retirement facts = %+v", held.retiredFacts())
	}
	held.Destroy()
	stored.Destroy()
}
