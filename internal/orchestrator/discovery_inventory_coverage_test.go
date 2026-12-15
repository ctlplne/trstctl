// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestFilesystemInventoryRequiresSameCompleteScanForRemoval(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const id = "44444444-4444-4444-8444-444444444472"
	const name = "coverage-agent"
	if err := s.UpsertAgent(ctx, store.Agent{ID: id, TenantID: tenantA, Name: name, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	o := orchestrator.NewOrchestrator(log, s, nil)
	one := strings.Repeat("a", 64)
	two := strings.Repeat("b", 64)
	cert := store.DiscoveryFinding{Kind: "x509_certificate", Ref: "/test/orders.pem", Fingerprint: "abcd"}
	for _, bad := range []orchestrator.InventoryCoverage{{FilesystemScope: "not-a-digest"}, {FilesystemIncomplete: true}, {FilesystemScope: strings.Repeat("x", 64)}} {
		if _, _, _, err := o.RecordAgentInventoryWithCoverage(ctx, tenantA, name, id, "filesystem", nil, bad); !errors.Is(err, orchestrator.ErrDiscoveryFindingInvalid) {
			t.Fatalf("bad scope was accepted: %v", err)
		}
	}
	scan := func(scope string, incomplete bool, refused int, rows ...store.DiscoveryFinding) store.DiscoveryRun {
		t.Helper()
		run, n, rejected, err := o.RecordAgentInventoryWithCoverage(ctx, tenantA, name, id, "filesystem", rows, orchestrator.InventoryCoverage{FilesystemScope: scope, FilesystemIncomplete: incomplete, Refused: refused})
		if err != nil || n != len(rows) || rejected != refused {
			t.Fatalf("recorded=%d rejected=%d err=%v", n, rejected, err)
		}
		got, err := s.GetDiscoveryRun(ctx, tenantA, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != run.Status || got.Rejected != refused {
			t.Fatalf("run does not match event: %+v", got)
		}
		if incomplete || refused > 0 {
			if got.Status != "partial" || len(got.TargetResults) != 1 || got.TargetResults[0].Status != "failed" || got.Error == "" {
				t.Fatalf("incomplete scan: %+v", got)
			}
		} else if got.Status != "succeeded" {
			t.Fatalf("unusable scan: %+v", got)
		}
		return got
	}
	original := scan(one, false, 0, cert)
	rows, err := s.ListDiscoveryFindingsPage(ctx, tenantA, original.ID, store.ZeroUUID, 5)
	if err != nil || len(rows) != 1 {
		t.Fatalf("observations %d err=%v", len(rows), err)
	}
	ids := []string{rows[0].ID}
	check := func(stage string, gone bool) {
		t.Helper()
		removed, err := s.FilesystemAbsences(ctx, tenantA, ids)
		if err != nil || !removed[ids[0]].IsZero() != gone {
			t.Fatalf("%s: absence %v err=%v want %v", stage, removed, err, gone)
		}
		foreign, err := s.FilesystemAbsences(ctx, tenantB, ids)
		if err != nil || len(foreign) != 0 {
			t.Fatalf("cross-tenant: %v err=%v", foreign, err)
		}
		m, err := s.ListDiscoveryMonitoringSourcesPage(ctx, tenantA, store.ZeroUUID, 5)
		if err != nil || len(m) != 1 || m[0].FindingCount != 1 || m[0].OpenFindingCount != 1-len(removed) {
			t.Fatalf("%s: monitoring %+v err=%v", stage, m, err)
		}
	}
	check("reported", false)
	scan(two, false, 0)
	check("other scope", false)
	scan(one, true, 0)
	check("partial", false)
	scan(one, false, 1)
	check("transport rejection", false)
	scan(one, false, 0)
	check("empty", true)
	scan(one, true, 0, cert)
	check("rediscovered", false)
}
