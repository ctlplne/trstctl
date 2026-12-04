// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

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
	got, err := New(nil, nil, nil).scopedSyncWriteAction(context.Background(), "t", target,
		store.Secret{Name: "shop/dev/db", Version: 1}, "db", true, store.SecretScopedSyncKey{}, digests)
	if err != nil || got != "update" {
		t.Fatalf("action = %q, %v, want update", got, err)
	}
	if target.reads != 0 || len(digests) != 0 {
		t.Fatalf("an unmanaged key was read back: reads=%d digests=%v", target.reads, digests)
	}
}
