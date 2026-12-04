// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0471SlackLinksFollowTheWorkspace: a reinstall into the same workspace
// keeps the user links, a reinstall into another one drops them, and one link
// can be ended without touching the others.
func TestC0471SlackLinksFollowTheWorkspace(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	now := time.Now().UTC()
	apply := func(fn func(tx pgx.Tx) error) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, fn); err != nil {
			t.Fatal(err)
		}
	}
	install := func(team string, seq uint64) {
		t.Helper()
		apply(func(tx pgx.Tx) error {
			return st.ApplySlackInstalledTx(ctx, tx, store.SlackInstall{TenantID: tenantA, TeamID: team, TeamName: team,
				BotUserID: "U0BOT", AppID: "A0APP", SealedBotToken: []byte("sealed"), InstalledBy: "admin"}, now, seq)
		})
	}
	links := func() []store.SlackUserLink {
		t.Helper()
		out, err := st.ListSlackUserLinks(ctx, tenantA, "")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	install("T0FIRST", 1)
	apply(func(tx pgx.Tx) error { return st.ApplySlackUserLinkedTx(ctx, tx, tenantA, "U0ALICE", "alice", now, 2) })
	apply(func(tx pgx.Tx) error { return st.ApplySlackUserLinkedTx(ctx, tx, tenantA, "U0BOB", "bob", now, 3) })
	if mine, err := st.ListSlackUserLinks(ctx, tenantA, "alice"); err != nil || len(mine) != 1 || mine[0].SlackUserID != "U0ALICE" {
		t.Fatalf("alice's links = %+v %v", mine, err)
	}
	if other, err := st.ListSlackUserLinks(ctx, tenantB, ""); err != nil || len(other) != 0 {
		t.Fatalf("another tenant sees %+v %v", other, err)
	}
	// A replayed unlink older than the link leaves it.
	apply(func(tx pgx.Tx) error { return st.ApplySlackUserUnlinkedTx(ctx, tx, tenantA, "U0BOB", 3) })
	if got := links(); len(got) != 2 {
		t.Fatalf("links after a stale unlink = %+v", got)
	}
	apply(func(tx pgx.Tx) error { return st.ApplySlackUserUnlinkedTx(ctx, tx, tenantA, "U0BOB", 4) })
	if got := links(); len(got) != 1 || got[0].SlackUserID != "U0ALICE" {
		t.Fatalf("links after ending bob's = %+v", got)
	}
	install("T0FIRST", 5)
	if got := links(); len(got) != 1 {
		t.Fatalf("a reinstall into the same workspace changed the links: %+v", got)
	}
	install("T0SECOND", 6)
	if got := links(); len(got) != 0 {
		t.Fatalf("links survived a move to another workspace: %+v", got)
	}
}
