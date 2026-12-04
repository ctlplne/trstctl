// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	configpkg "trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/store"
)

// TestC0543ScheduledAuditSummaryPositionIsTenantRelative proves a summary never carries
// the shared stream's head: other tenants' events must not move it.
func TestC0543ScheduledAuditSummaryPositionIsTenantRelative(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, configpkg.NATS{Mode: configpkg.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	a := &API{log: log}
	const (
		tenant = "11111111-1111-1111-1111-111111111111"
		other  = "33333333-3333-4333-8333-333333333333"
	)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if _, err := log.Append(ctx, events.Event{TenantID: other, Type: "identity.issued", Time: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := log.Append(ctx, events.Event{TenantID: tenant, Type: "identity.issued", Time: now}); err != nil {
		t.Fatal(err)
	}
	due := now.Add(time.Hour)
	schedule := store.ComplianceReportSchedule{ID: "22222222-2222-4222-8222-222222222222", NextRunAt: due, IntervalSeconds: 7200}
	wire, err := a.buildScheduledAuditSummary(ctx, tenant, schedule)
	if err != nil {
		t.Fatal(err)
	}
	var summary scheduledAuditSummary
	if err := json.Unmarshal(wire, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.RecordCount != 1 || summary.SourceHeadSequence != 1 || summary.FirstStreamSequence != 1 || summary.LastStreamSequence != 1 {
		t.Fatalf("summary positions = %+v, want the tenant's own ordinal 1 (the stream head is 6)", summary)
	}
}

// TestC0543EvidenceReportPositionIsTenantRelative proves an evidence report's
// source head is the tenant's own event count, not the shared stream's head.
func TestC0543EvidenceReportPositionIsTenantRelative(t *testing.T) {
	ctx := context.Background()
	st, log := newTenantLifecycleProjectionStore(t)
	a := &API{log: log, store: st}
	const (
		tenant = "11111111-1111-1111-1111-111111111111"
		other  = "33333333-3333-4333-8333-333333333333"
	)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if _, err := log.Append(ctx, events.Event{TenantID: other, Type: "identity.issued", Time: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := log.Append(ctx, events.Event{TenantID: tenant, Type: "identity.issued", Time: now}); err != nil {
		t.Fatal(err)
	}
	var kind string
	for k := range evidenceTemplates {
		kind = k
		break
	}
	report, err := a.buildEvidenceReport(ctx, tenant, kind, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if report.SourceHeadSequence != 1 {
		t.Fatalf("report source head = %d, want the tenant's own count 1 (the stream head is 6)", report.SourceHeadSequence)
	}
}
