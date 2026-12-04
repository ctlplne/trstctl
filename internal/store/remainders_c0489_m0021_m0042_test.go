// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// C0489/N0183: the decoy log cursor is durable and private to its tenant.
func TestC0489DecoyLogCursorIsDurablePerTenant(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const a, b = "c0489000-0000-4000-8b01-000000000000", "c0489000-0000-4000-8b02-000000000000"
	seedTenant(t, s, a)
	seedTenant(t, s, b)
	if _, ok, err := s.DecoyLogCursor(ctx, a, "pg"); err != nil || ok {
		t.Fatalf("empty cursor = %v %v", ok, err)
	}
	for _, off := range []int64{100, 2048} {
		if err := s.SaveDecoyLogCursor(ctx, a, "pg", store.DecoyLogCursor{File: "log/x.json", Offset: off}); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := s.DecoyLogCursor(ctx, a, "pg")
	if err != nil || !ok || got.File != "log/x.json" || got.Offset != 2048 {
		t.Fatalf("saved cursor = %+v %v %v", got, ok, err)
	}
	if _, ok, err := s.DecoyLogCursor(ctx, b, "pg"); err != nil || ok {
		t.Fatalf("another tenant sees the cursor: %v %v", ok, err)
	}
}

func insertTestToken(t *testing.T, s *store.Store, tenant, id, hash, via string) {
	t.Helper()
	ctx := context.Background()
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return s.ApplyAPITokenCreatedTx(ctx, tx, store.APITokenRecord{ID: id, TenantID: tenant, TokenHash: hash,
			Subject: "workload", Scopes: []string{"access:write"}, CreatedAt: time.Now().UTC(), MintedVia: via})
	}); err != nil {
		t.Fatal(err)
	}
}

// M0021: revoking a machine session revokes the tokens minted with it and what
// those minted; an unrelated token stays, and a token minted with a revoked
// credential is born revoked.
func TestM0021RevokingSessionRevokesTokensMintedFromIt(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "00210000-0000-4000-8b01-000000000000"
	seedTenant(t, s, tenant)
	const session, child, grandchild, other = "00210000-0000-4000-8000-000000000001", "00210000-0000-4000-8000-000000000002",
		"00210000-0000-4000-8000-000000000003", "00210000-0000-4000-8000-000000000004"
	insertTestToken(t, s, tenant, session, strings.Repeat("a", 64), "")
	insertTestToken(t, s, tenant, child, strings.Repeat("b", 64), session)
	insertTestToken(t, s, tenant, grandchild, strings.Repeat("c", 64), child)
	insertTestToken(t, s, tenant, other, strings.Repeat("d", 64), "")
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return s.ApplyAPITokensMintedViaRevokedTx(ctx, tx, tenant, session, "admin", "minting machine session revoked", time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{child: true, grandchild: true, other: false} {
		rec, err := s.GetAPIToken(ctx, tenant, id)
		if err != nil || (rec.RevokedAt != nil) != want {
			t.Fatalf("token %s revoked=%v err=%v, want revoked=%v", id, rec.RevokedAt != nil, err, want)
		}
	}
	// The session row itself is revoked by its own event; a late mint is born revoked.
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return s.ApplyAPITokenRevokedTx(ctx, tx, tenant, session, "admin", "machine session revoked", time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	const late = "00210000-0000-4000-8000-000000000005"
	insertTestToken(t, s, tenant, late, strings.Repeat("e", 64), session)
	if rec, err := s.GetAPIToken(ctx, tenant, late); err != nil || rec.RevokedAt == nil {
		t.Fatalf("a token minted with a revoked session = %+v %v, want revoked", rec, err)
	}
}

// M0042: revoking a subject "created before" leaves later sessions alone.
func TestM0042RevokeSubjectCreatedBeforeKeepsLaterSessions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "00420000-0000-4000-8b01-000000000000"
	seedTenant(t, s, tenant)
	cut := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(hash string, created time.Time) {
		t.Helper()
		if err := s.CreateBrowserSession(ctx, store.BrowserSession{TenantID: tenant, SessionHash: strings.Repeat(hash, 64),
			SubjectHash: strings.Repeat("9", 64), ExpiresAt: created.Add(time.Hour), CreatedAt: created, LastSeenAt: created}); err != nil {
			t.Fatal(err)
		}
	}
	mk("1", cut.Add(-time.Minute))
	mk("2", cut.Add(time.Minute))
	if err := s.RevokeBrowserSessionsBySubjectCreatedBefore(ctx, tenant, strings.Repeat("9", 64), "", cut, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for hash, want := range map[string]bool{"1": true, "2": false} {
		got, err := s.GetBrowserSession(ctx, tenant, strings.Repeat(hash, 64))
		if err != nil || (got.RevokedAt != nil) != want {
			t.Fatalf("session %s revoked=%v err=%v, want %v", hash, got.RevokedAt != nil, err, want)
		}
	}
}
