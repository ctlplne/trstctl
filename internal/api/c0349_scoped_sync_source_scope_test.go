// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0349ScopedSyncFollowsSourceEnvironmentScope proves a non-member of a
// restricted source environment cannot read, list, re-mode or remove the
// definition, and its key rows leave out hidden source names (C0349, C0350).
func TestC0349ScopedSyncFollowsSourceEnvironmentScope(t *testing.T) {
	f := newScopeFixture(t)
	restricted := store.SecretScopedSync{ID: "a", SourcePrefix: restrictedPrefix}
	open := store.SecretScopedSync{ID: "b", SourcePrefix: "shop/dev/"}
	for _, write := range []bool{false, true} {
		err := f.a.requireScopedSyncSourceScope(f.reader(), f.tenant, restricted, write)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusNotFound {
			t.Fatalf("write=%v restricted err = %v, want 404", write, err)
		}
		if err := f.a.requireScopedSyncSourceScope(f.reader(), f.tenant, open, write); err != nil {
			t.Fatalf("write=%v open source refused: %v", write, err)
		}
	}
	if !hiddenByAnyPrefix(restrictedPrefix+"db", []string{restrictedPrefix}) || hiddenByAnyPrefix("shop/dev/db", []string{restrictedPrefix}) {
		t.Fatal("hiddenByAnyPrefix mismatch")
	}
}
