// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// TestN0064PAMSignInCursorPersistsAndNeverMovesBack proves the previous-read
// time of a sign-in source survives in the database and only moves forward.
func TestN0064PAMSignInCursorPersistsAndNeverMovesBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Fixture tenant"}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.PAMSignInCursor(ctx, tenantA, "src-1"); err != nil || found {
		t.Fatalf("empty cursor: found=%v err=%v", found, err)
	}
	first := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := st.SavePAMSignInCursor(ctx, tenantA, "src-1", first); err != nil {
		t.Fatal(err)
	}
	if err := st.SavePAMSignInCursor(ctx, tenantA, "src-1", first.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, found, err := st.PAMSignInCursor(ctx, tenantA, "src-1")
	if err != nil || !found || !got.Equal(first) {
		t.Fatalf("cursor = %s found=%v err=%v, want %s", got, found, err, first)
	}
	if err := st.SavePAMSignInCursor(ctx, tenantA, "src-1", first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.PAMSignInCursor(ctx, tenantA, "src-1"); !got.Equal(first.Add(time.Minute)) {
		t.Fatalf("cursor did not advance: %s", got)
	}
}
