// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

const noticeTenantA = "4990a000-0000-4000-8000-0000000000a1"
const noticeTenantB = "4990b000-0000-4000-8000-0000000000b1"

func TestRestoreNoticeStaysOpenUntilAnAdministratorConfirmsIt(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTenant(t, s, noticeTenantA)
	seedTenant(t, s, noticeTenantB)
	if n, err := s.LatestRestoreNotice(ctx, noticeTenantA); err != nil || n != nil {
		t.Fatalf("a deployment that was never restored has a notice: %v, %v", n, err)
	}
	cut := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		VALUES ($2::uuid, '49900000-0000-4000-8000-0000000000c1'::uuid, $1), ($3::uuid, '49900000-0000-4000-8000-0000000000c1'::uuid, $1)`,
		cut, noticeTenantA, noticeTenantB); err != nil {
		t.Fatal(err)
	}
	notice, err := s.LatestRestoreNotice(ctx, noticeTenantA)
	if err != nil || notice == nil || notice.AcknowledgedAt != nil || !notice.CutAt.Equal(cut) {
		t.Fatalf("notice = %+v, %v", notice, err)
	}
	confirmed := cut.Add(3 * time.Hour)
	confirmRestoreNotice(t, s, noticeTenantA, "alice", cut, confirmed)
	if notice, _ = s.LatestRestoreNotice(ctx, noticeTenantA); notice == nil || notice.AcknowledgedAt == nil || notice.AcknowledgedBy != "alice" || !notice.AcknowledgedAt.Equal(confirmed) {
		t.Fatalf("notice after confirmation = %+v", notice)
	}
	// Another organization's administrators still have to confirm their own.
	if notice, _ = s.LatestRestoreNotice(ctx, noticeTenantB); notice == nil || notice.AcknowledgedAt != nil {
		t.Fatalf("a confirmation in one organization closed another's notice: %+v", notice)
	}
	confirmRestoreNotice(t, s, noticeTenantA, "bob", cut, confirmed.Add(time.Hour))
	if notice, _ = s.LatestRestoreNotice(ctx, noticeTenantA); notice == nil || notice.AcknowledgedBy != "alice" {
		t.Fatalf("a second confirmation changed the first: %+v", notice)
	}
	// The event of the first confirmation is in every later backup. Replayed after a
	// restore of one, it must not confirm that restore.
	later := cut.Add(24 * time.Hour)
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		VALUES ($2::uuid, '49900000-0000-4000-8000-0000000000c4'::uuid, $1)`, later, noticeTenantA); err != nil {
		t.Fatal(err)
	}
	confirmRestoreNotice(t, s, noticeTenantA, "alice", cut, confirmed)
	if notice, _ = s.LatestRestoreNotice(ctx, noticeTenantA); notice == nil || !notice.CutAt.Equal(later) || notice.AcknowledgedAt != nil {
		t.Fatalf("an earlier confirmation closed the notice of a later restore: %+v", notice)
	}
}

func confirmRestoreNotice(t *testing.T, s *store.Store, tenantID, subject string, cutAt, at time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return s.AcknowledgeRestoreNoticesTx(ctx, tx, tenantID, subject, cutAt, at)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreNoticeIsLoggedByExactlyOneStart(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTenant(t, s, noticeTenantA)
	if n, err := s.RestoreNoticeToLog(ctx); err != nil || n != nil {
		t.Fatalf("a deployment that was never restored logs a notice: %v, %v", n, err)
	}
	cut := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		VALUES ($1::uuid, '49900000-0000-4000-8000-0000000000c2'::uuid, $2)`, noticeTenantA, cut); err != nil {
		t.Fatal(err)
	}
	first, err := s.RestoreNoticeToLog(ctx)
	if err != nil || first == nil || !first.CutAt.Equal(cut) {
		t.Fatalf("first start = %+v, %v", first, err)
	}
	if second, err := s.RestoreNoticeToLog(ctx); err != nil || second != nil {
		t.Fatalf("second start logged the notice again: %+v, %v", second, err)
	}
}

func TestRestoreNoticeRowsAreIsolatedByTenant(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTenant(t, s, noticeTenantA)
	seedTenant(t, s, noticeTenantB)
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		VALUES ($1::uuid, '49900000-0000-4000-8000-0000000000c3'::uuid, now())`, noticeTenantA); err != nil {
		t.Fatal(err)
	}
	if n, err := s.LatestRestoreNotice(ctx, noticeTenantB); err != nil || n != nil {
		t.Fatalf("tenant B reads tenant A's notice: %+v, %v", n, err)
	}
	confirmRestoreNotice(t, s, noticeTenantB, "eve", time.Now().Add(time.Hour), time.Now())
	if n, _ := s.LatestRestoreNotice(ctx, noticeTenantA); n == nil || n.AcknowledgedAt != nil {
		t.Fatalf("tenant B closed tenant A's notice: %+v", n)
	}
}
