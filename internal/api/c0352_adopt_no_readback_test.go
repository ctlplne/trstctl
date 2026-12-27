// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

type c0352Target struct{ reads int }

func (*c0352Target) ListKeys(context.Context, string, int) ([]string, error) { return nil, nil }
func (t *c0352Target) ReadDigest(context.Context, string) (bool, string, error) {
	t.reads++
	return true, "digest", nil
}
func (*c0352Target) Delete(context.Context, string) error { return nil }

// TestC0352AdoptedKeyIsNotReadBack proves a destination key the sync never wrote
// is reported as an update without reading its stored value.
func TestC0352AdoptedKeyIsNotReadBack(t *testing.T) {
	target := &c0352Target{}
	digests := map[string]string{}
	got, outside, err := New(nil, nil, nil).scopedSyncWriteAction(context.Background(), "t", target, "kv",
		store.Secret{Name: "shop/dev/db", Version: 1}, "db", true, store.SecretScopedSyncKey{}, digests)
	if err != nil || got != "update" || outside {
		t.Fatalf("action = %q, %v, want update", got, err)
	}
	if target.reads != 0 || len(digests) != 0 {
		t.Fatalf("an unmanaged key was read back: reads=%d digests=%v", target.reads, digests)
	}
}

// TestC0352ManagedDestinationDigestIsKeyed proves a managed key's destination
// state joins the plan only as a keyed, tenant- and sync-bound MAC: the plan
// still goes stale when the destination changes, but the published value is
// not the unkeyed SHA-256 a caller could test guesses against.
func TestC0352ManagedDestinationDigestIsKeyed(t *testing.T) {
	serverKey := bytes.Repeat([]byte{0x52}, 32)
	a := &API{commandMAC: func(domain, material []byte) ([]byte, error) {
		return crypto.HMACSHA256(serverKey, append(append(append([]byte(nil), domain...), 0), material...)), nil
	}}
	bind := func(tenant, sync, key, value string) string {
		t.Helper()
		got, err := a.scopedSyncDestinationBinding(tenant, sync, key, crypto.SHA256Hex([]byte(value)))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	guess := "hunter2"
	got := bind("t1", "s1", "db", guess)
	if !strings.HasPrefix(got, "hmac-sha256:") || strings.Contains(got, crypto.SHA256Hex([]byte(guess))) {
		t.Fatalf("destination binding is not keyed: %q", got)
	}
	if got == bind("t1", "s1", "db", "other") {
		t.Fatal("a destination change no longer changes the plan")
	}
	if got == bind("t2", "s1", "db", guess) || got == bind("t1", "s2", "db", guess) || got == bind("t1", "s1", "db2", guess) {
		t.Fatal("binding is not separated by tenant, sync and key")
	}
	if empty, err := a.scopedSyncDestinationBinding("t1", "s1", "db", ""); err != nil || empty != "" {
		t.Fatalf("an absent destination = %q, %v", empty, err)
	}
	if _, err := (&API{}).scopedSyncDestinationBinding("t1", "s1", "db", "x"); err == nil {
		t.Fatal("a deployment without the command MAC published an unkeyed binding")
	}
}
