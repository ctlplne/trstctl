// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestCAAccountOrderHistorySurvivesLaterSightings(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	source := uuid(tenantA, 810)
	start := time.Now().UTC().Truncate(time.Second)
	upsertSource := func(tx pgx.Tx, at time.Time) error {
		return s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: source, TenantID: tenantA, Kind: "cloud_certificate",
			Name: "Payments", Config: []byte(`{}`), CreatedAt: start, UpdatedAt: at})
	}
	runID := func(generation int) string { return uuid(tenantA, 820+generation) }
	applyRun := func(tx pgx.Tx, generation int, status string, discovered int, orders map[int]int) error {
		run := store.DiscoveryRun{ID: runID(generation), TenantID: tenantA, SourceID: source, Status: "queued",
			CreatedAt: start.Add(time.Duration(2*generation+1) * time.Second)}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, run); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunStartedTx(ctx, tx, tenantA, run.ID, run.CreatedAt); err != nil {
			return err
		}
		for order, version := range orders {
			ref := fmt.Sprintf("https://example.test/services/v2/order/certificate/%d", order)
			f := store.DiscoveryFinding{TenantID: tenantA, SourceID: source, RunID: run.ID, ID: uuid(tenantA, 1000+version),
				Kind: "x509_certificate", Ref: ref, Provenance: "cloud:digicert-certcentral:" + ref,
				Fingerprint: fmt.Sprintf("%064x", version), Metadata: []byte(fmt.Sprintf(`{"provider_certificate_id":"%d"}`, version)),
				DiscoveredAt: run.CreatedAt, ProjectionEventSequence: int64(1 + generation)}
			if err := s.ApplyDiscoveryFindingRecordedWithAlertTx(ctx, tx, f, "", nil, ""); err != nil {
				return err
			}
		}
		done := run.CreatedAt.Add(time.Second)
		run.Status, run.CompletedAt, run.Targets, run.Discovered = status, &done, 1, discovered
		run.TargetResults = []store.DiscoveryTargetResult{{Kind: "cloud_provider", Target: "digicert-certcentral", Status: status}}
		return s.ApplyDiscoveryRunCompletedTx(ctx, tx, run)
	}
	first, second := map[int]int{}, map[int]int{}
	for order := 1; order <= 103; order++ {
		first[order], second[order] = order, order
	}
	second[1], second[104] = 201, 104
	delete(second, 2)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := upsertSource(tx, start); err != nil {
			return err
		}
		if err := applyRun(tx, 0, "succeeded", len(first), first); err != nil {
			return err
		}
		if err := applyRun(tx, 1, "failed", 0, nil); err != nil {
			return err
		}
		if err := applyRun(tx, 2, "succeeded", len(second), second); err != nil {
			return err
		}
		if err := applyRun(tx, 3, "succeeded", 0, nil); err != nil {
			return err
		}
		return applyRun(tx, 4, "succeeded", 7, nil)
	}); err != nil {
		t.Fatal(err)
	}
	page := func(tenant string, generation int, after int64) store.CAAccountComparison {
		t.Helper()
		out, err := s.CompareCAAccountRun(ctx, tenant, runID(generation), after)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	old := page(tenantA, 0, 0)
	if old.Status != "baseline" || len(old.Items) != 100 || old.Items[0].CurrentCertificate != "1" || old.Items[0].Status != "observed" {
		t.Fatalf("baseline lost original paginated observations: %+v", old)
	}
	next := page(tenantA, 2, 0)
	if next.PreviousRunID != runID(0) || next.Status != "compared" || next.NextAfter != "100" || len(next.Items) != 100 ||
		next.Items[0].Status != "replaced" || next.Items[0].PreviousCertificate != "1" || next.Items[0].CurrentCertificate != "201" ||
		next.Items[0].PreviousFingerprint == next.Items[0].CurrentFingerprint || next.Items[1].Status != "no_longer_reported" || next.Items[2].Status != "unchanged" {
		t.Fatalf("account comparison lost lineage or fingerprints: %+v", next)
	}
	last := page(tenantA, 2, 100)
	if len(last.Items) != 4 || last.Items[0].OrderID != "101" || last.Items[3].Status != "newly_reported" || last.NextAfter != "" {
		t.Fatalf("last page: %+v", last)
	}
	empty := page(tenantA, 3, 0)
	if empty.Status != "compared" || empty.PreviousRunID != runID(2) || len(empty.Items) != 100 || empty.Items[0].Status != "no_longer_reported" {
		t.Fatalf("empty complete account: %+v", empty)
	}
	for _, invalid := range []store.CAAccountComparison{page(tenantB, 2, 0), page(tenantA, 1, 0), page(tenantA, 4, 0)} {
		if invalid.Status != "unavailable" || len(invalid.Items) != 0 {
			t.Fatalf("unverified comparison: %+v", invalid)
		}
	}
	// A later complete read can confirm the same version of an older order.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return applyRun(tx, 5, "succeeded", len(second), second)
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tenant  string
		order   string
		version int
		want    bool
	}{
		{tenantA, "3", 3, true},
		{tenantA, "1", 1, false},
		{tenantA, "2", 2, false},
		{tenantB, "3", 3, false},
	} {
		ref := store.SwitchingAccountOrder{RunID: runID(0), OrderID: tc.order, Fingerprint: fmt.Sprintf("%064x", tc.version)}
		current, err := s.CurrentCAAccountOrder(ctx, tc.tenant, ref)
		if err != nil || current != tc.want {
			t.Fatalf("current account order %s/%s: got %v, want %v: %v", tc.tenant, tc.order, current, tc.want, err)
		}
	}
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("capture account order history: count=%d err=%v", count, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return upsertSource(tx, start.Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	changed := page(tenantA, 2, 0)
	if changed.Status != "unavailable" || len(changed.Items) != 0 {
		t.Fatalf("changed source declaration: %+v", changed)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	restored := page(tenantA, 2, 0)
	if restored.Status != "compared" || restored.PreviousRunID != runID(0) || len(restored.Items) != 100 || restored.Items[0] != next.Items[0] {
		t.Fatalf("restored order comparison: %+v", restored)
	}
}
