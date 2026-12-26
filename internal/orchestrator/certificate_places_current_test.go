// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// The places of a certificate and the matching keys follow the last reading of each place: a file
// that holds another certificate now, or that a complete scan no longer lists, is not one of them.
// A place that a scan could not read stays.
func TestCertificatePlacesAndKeysShowOnlyWhatTheLastReadingFound(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	agents := []string{"44444444-4444-4444-8444-444444444491", "44444444-4444-4444-8444-444444444492", "44444444-4444-4444-8444-444444444493"}
	names := []string{"web-1", "web-2", "web-3"}
	for i, id := range agents {
		if err := s.UpsertAgent(ctx, store.Agent{ID: id, TenantID: tenantA, Name: names[i], Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	o := orchestrator.NewOrchestrator(log, s, nil)
	if err := o.RegisterTenant(ctx, tenantA, "Scan customer", "register"); err != nil {
		t.Fatal(err)
	}
	old, renewed, spki := strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)
	scope := strings.Repeat("a", 64)
	const certPath, keyPath = "/etc/ssl/site.pem", "/etc/ssl/site.key"
	scan := func(host int, source string, incomplete bool, rows ...store.DiscoveryFinding) {
		t.Helper()
		if _, _, _, err := o.RecordAgentInventoryWithCoverage(ctx, tenantA, names[host], agents[host], source, rows,
			orchestrator.InventoryCoverage{FilesystemScope: scope, FilesystemIncomplete: incomplete}); err != nil {
			t.Fatal(err)
		}
	}
	cert := func(fingerprint string) store.DiscoveryFinding {
		return store.DiscoveryFinding{Kind: "x509_certificate", Ref: certPath, Fingerprint: fingerprint}
	}
	key := store.DiscoveryFinding{Kind: "private_key", Ref: keyPath, Fingerprint: spki}
	places := func(stage string, want ...string) {
		t.Helper()
		got, notShown, err := s.ListCertificatePlaces(ctx, tenantA, old)
		if err != nil || notShown != 0 {
			t.Fatalf("%s: %d not shown, %v", stage, notShown, err)
		}
		servers := make([]string, 0, len(got))
		for _, p := range got {
			servers = append(servers, strings.Split(p.Server, ":")[1])
		}
		slices.Sort(servers)
		if !slices.Equal(servers, want) {
			t.Fatalf("%s: places on %v, want %v (%+v)", stage, servers, want, got)
		}
	}
	keys := func(stage string, want int) {
		t.Helper()
		got, err := s.ListCertificateKeyObservations(ctx, tenantA, spki)
		if err != nil || len(got) != want {
			t.Fatalf("%s: %d key copies (%v), want %d", stage, len(got), err, want)
		}
	}
	for host := range agents {
		scan(host, "filesystem", false, cert(old))
	}
	scan(0, "private-key", false, key)
	scan(1, "private-key", false, key)
	places("installed", "web-1", "web-2", "web-3")
	keys("installed", 2)

	scan(0, "filesystem", false, cert(renewed))
	scan(1, "filesystem", false)
	scan(2, "filesystem", true)
	places("one renewed, one removed, one unread", "web-3")

	scan(0, "private-key", false)
	scan(1, "private-key", true)
	keys("one key deleted, one unread", 1)
}
