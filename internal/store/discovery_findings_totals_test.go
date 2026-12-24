// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/store"
)

// The Discover page's headline figures come from the server and agree with
// the removed_at the findings list shows: a finding its source no longer
// reports is not unmanaged, whatever page it sits on.
func TestDiscoveryFindingTotalsCountTheWholeEstate(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	agentID := uuid(tenantA, 7000)
	type run struct {
		id, source string
		at         time.Time
	}
	sources := map[string]string{"agent": uuid(tenantA, 7101), "mcp": uuid(tenantA, 7102), "drift": uuid(tenantA, 7103)}
	kinds := map[string]string{"agent": "agent", "mcp": "agent", "drift": "drift"}
	runs := map[string]run{
		"fs1":  {uuid(tenantA, 7201), sources["agent"], now.Add(-3 * time.Hour)},
		"fs2":  {uuid(tenantA, 7202), sources["agent"], now.Add(-2 * time.Hour)},
		"mcp1": {uuid(tenantA, 7203), sources["mcp"], now.Add(-3 * time.Hour)},
		"mcp2": {uuid(tenantA, 7204), sources["mcp"], now.Add(-2 * time.Hour)},
		"dr":   {uuid(tenantA, 7205), sources["drift"], now.Add(-time.Hour)},
	}
	finding := func(n int, runKey, kind string, risk int) store.DiscoveryFinding {
		r := runs[runKey]
		id := uuid(tenantA, 7300+n)
		return store.DiscoveryFinding{ID: id, TenantID: tenantA, RunID: r.id, SourceID: r.source, Kind: kind, Ref: "ref-" + id,
			Provenance: "totals", Fingerprint: "fp-" + id, RiskScore: risk, Metadata: []byte(`{}`), DiscoveredAt: now}
	}
	findings := []store.DiscoveryFinding{
		finding(1, "fs1", "x509_certificate", 80), // a later scan of the same directory no longer lists it
		finding(2, "fs2", "x509_certificate", 80), // open
		finding(3, "mcp1", "mcp_server", 90),      // the newest report no longer lists it
		finding(4, "mcp2", "mcp_server", 10),      // open
		finding(5, "dr", "credential_drift", 75),  // open
		finding(6, "dr", "credential_drift", 10),  // dismissed
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status) VALUES ($1, $2, 'totals-agent', 'active')`, agentID, tenantA); err != nil {
			return err
		}
		for name, id := range sources {
			if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
				ID: id, TenantID: tenantA, Kind: kinds[name], Name: "totals-" + name, Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		for _, r := range runs {
			if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: r.id, TenantID: tenantA, SourceID: r.source, Status: "queued", CreatedAt: r.at}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE discovery_runs SET status = 'succeeded', completed_at = $3, created_at = $3,
				executed_by_agent_id = $4, target_results = '[{"kind":"filesystem","status":"succeeded","target":"/etc/ssl"}]'
				WHERE tenant_id = $1 AND id = $2`, tenantA, r.id, r.at, agentID); err != nil {
				return err
			}
		}
		for _, f := range findings {
			if err := s.ApplyDiscoveryFindingRecordedTx(ctx, tx, f); err != nil {
				return err
			}
		}
		return s.ApplyDiscoveryFindingTriageChangedTx(ctx, tx, store.DiscoveryFindingTriageChange{
			TenantID: tenantA, FindingID: findings[5].ID, Status: string(discovery.TriageDismissed),
			Actor: "alice@example.test", Reason: "expected", ChangedAt: now,
		})
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Another tenant's findings never count.
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		src, runID := uuid(tenantB, 7101), uuid(tenantB, 7201)
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: src, TenantID: tenantB, Kind: "drift", Name: "b", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenantB, SourceID: src, Status: "queued", CreatedAt: now}); err != nil {
			return err
		}
		return s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: uuid(tenantB, 7301), TenantID: tenantB, RunID: runID, SourceID: src,
			Kind: "other", Ref: "b", Provenance: "totals", RiskScore: 99, Metadata: []byte(`{}`), DiscoveredAt: now})
	}); err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	for _, tc := range []struct {
		name   string
		filter store.DiscoveryFindingFilter
		want   store.DiscoveryFindingTotals
	}{
		{"all", store.DiscoveryFindingFilter{}, store.DiscoveryFindingTotals{Findings: 6, Unmanaged: 3, HighRisk: 2, Kinds: 3, Drift: 2}},
		{"drift sources", store.DiscoveryFindingFilter{SourceKind: "drift"}, store.DiscoveryFindingTotals{Findings: 2, Unmanaged: 1, HighRisk: 1, Kinds: 1, Drift: 2}},
		{"one kind", store.DiscoveryFindingFilter{Kind: "mcp_server"}, store.DiscoveryFindingTotals{Findings: 2, Unmanaged: 1, HighRisk: 0, Kinds: 1}},
		{"one run", store.DiscoveryFindingFilter{RunID: runs["fs1"].id}, store.DiscoveryFindingTotals{Findings: 1}},
		{"fingerprint", store.DiscoveryFindingFilter{Fingerprint: "fp-" + findings[1].ID}, store.DiscoveryFindingTotals{Findings: 1, Unmanaged: 1, HighRisk: 1, Kinds: 1}},
		{"triage status", store.DiscoveryFindingFilter{TriageStatus: "dismissed"}, store.DiscoveryFindingTotals{Findings: 1, Drift: 1}},
	} {
		got, err := s.DiscoveryFindingTotals(ctx, tenantA, tc.filter)
		if err != nil || got != tc.want {
			t.Errorf("%s: totals = %+v (%v), want %+v", tc.name, got, err, tc.want)
		}
	}
	// The list keeps the same open set that the totals count, and the rest is closed.
	ids := func(filter store.DiscoveryFindingFilter) map[string]bool {
		t.Helper()
		rows, err := s.ListDiscoveryFindingsFiltered(ctx, tenantA, filter, store.ZeroUUID, 50)
		if err != nil {
			t.Fatalf("list %+v: %v", filter, err)
		}
		out := map[string]bool{}
		for _, row := range rows {
			out[row.ID] = true
		}
		return out
	}
	open, closed := ids(store.DiscoveryFindingFilter{State: "open"}), ids(store.DiscoveryFindingFilter{State: "closed"})
	wantOpen := map[string]bool{findings[1].ID: true, findings[3].ID: true, findings[4].ID: true}
	if len(open) != len(wantOpen) || len(closed) != 3 {
		t.Fatalf("open = %v, closed = %v; want the 3 open findings and the 3 others", open, closed)
	}
	for id := range wantOpen {
		if !open[id] || closed[id] {
			t.Errorf("finding %s should be open", id)
		}
	}
	if got := ids(store.DiscoveryFindingFilter{ExcludeKind: "x509_certificate"}); len(got) != 4 || got[findings[0].ID] || got[findings[1].ID] {
		t.Errorf("excluding a kind lists %v", got)
	}
	if got, err := s.DiscoveryFindingTotals(ctx, tenantB, store.DiscoveryFindingFilter{}); err != nil || got != (store.DiscoveryFindingTotals{Findings: 1, Unmanaged: 1, HighRisk: 1, Kinds: 1, Drift: 1}) {
		t.Errorf("tenant B totals = %+v (%v)", got, err)
	}
}
