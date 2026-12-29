// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A certificate that only a scan knows, and that a complete later scan of every place it was
// found no longer lists, is no longer in use. A scan that is cut off proves nothing, and the
// certificate is active again as soon as a scan lists it.
func TestCertificateNoLongerFoundByACompleteScanOfEveryPlace(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const idA, idB = "44444444-4444-4444-8444-444444444481", "44444444-4444-4444-8444-444444444482"
	for _, a := range []store.Agent{{ID: idA, Name: "web-1"}, {ID: idB, Name: "web-2"}} {
		a.TenantID, a.Status = tenantA, "active"
		if err := s.UpsertAgent(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	o := orchestrator.NewOrchestrator(log, s, nil)
	if err := o.RegisterTenant(ctx, tenantA, "Scan customer", "register"); err != nil {
		t.Fatal(err)
	}
	scopeA, scopeB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	fingerprint := strings.Repeat("c", 64)
	meta, err := json.Marshal(map[string]string{
		"subject": "CN=site01.example.test", "issuer": "CN=site01.example.test", "serial": "01", "key_algorithm": "ECDSA",
		"not_before": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "not_after": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	file := func(path string) store.DiscoveryFinding {
		return store.DiscoveryFinding{Kind: "x509_certificate", Ref: path, Fingerprint: fingerprint, Metadata: meta}
	}
	scan := func(agent, id, scope string, incomplete bool, rows ...store.DiscoveryFinding) {
		t.Helper()
		if _, _, _, err := o.RecordAgentInventoryWithCoverage(ctx, tenantA, agent, id, "filesystem", rows,
			orchestrator.InventoryCoverage{FilesystemScope: scope, FilesystemIncomplete: incomplete}); err != nil {
			t.Fatal(err)
		}
	}
	status := func(stage, want string) {
		t.Helper()
		got, err := s.GetCertificateByFingerprint(ctx, tenantA, fingerprint)
		if err != nil || got.Status != want {
			t.Fatalf("%s: status %q (%v), want %q", stage, got.Status, err, want)
		}
	}
	scan("web-1", idA, scopeA, false, file("/etc/ssl/site01.pem"))
	scan("web-2", idB, scopeB, false, file("/srv/site01.pem"))
	status("seen in two places", "active")
	scan("web-1", idA, scopeA, false)
	status("gone from one place only", "active")
	scan("web-2", idB, scopeB, true)
	status("a cut off scan proves nothing", "active")
	scan("web-2", idB, scopeB, false)
	status("gone from every place", "not_found")
	scan("web-1", idA, scopeA, false, file("/etc/ssl/site01.pem"))
	status("seen again", "active")
}

// A root that a host's trust store holds is a trust anchor, not a certificate in use.
func TestTrustStoreRootIsNoActiveCertificate(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const id = "44444444-4444-4444-8444-444444444483"
	if err := s.UpsertAgent(ctx, store.Agent{ID: id, TenantID: tenantA, Name: "laptop", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	o := orchestrator.NewOrchestrator(log, s, nil)
	if err := o.RegisterTenant(ctx, tenantA, "Scan customer", "register"); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("d", 64)
	meta, err := json.Marshal(map[string]string{
		"subject": "CN=Example Root", "issuer": "CN=Example Root", "serial": "02", "key_algorithm": "RSA",
		"not_after": time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := o.RecordAgentInventory(ctx, tenantA, "laptop", id, "trust-store",
		[]store.DiscoveryFinding{{Kind: "trust-store", Ref: "system:Example Root", Fingerprint: fingerprint, Metadata: meta}}); err != nil {
		t.Fatal(err)
	}
	status := func(stage, want string) {
		t.Helper()
		if got, err := s.GetCertificateByFingerprint(ctx, tenantA, fingerprint); err != nil || got.Status != want {
			t.Fatalf("%s: status %q (%v), want %q", stage, got.Status, err, want)
		}
	}
	status("in a trust store", store.CertificateTrustAnchor)

	// A network scan meets it at an address: a self-signed certificate can be trusted by its
	// clients and used by its server, and its end matters.
	const sourceID, runID = "44444444-4444-4444-8444-444444444401", "44444444-4444-4444-8444-444444444402"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: tenantA, Kind: "network", Name: "office",
			Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenantA, SourceID: sourceID, Status: "running", RequestedBy: "test", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.RecordDiscoveryFinding(ctx, tenantA, store.DiscoveryFinding{RunID: runID, SourceID: sourceID, Kind: "x509_certificate",
		Ref: "203.0.113.5:443", Provenance: "network:203.0.113.5:443", Fingerprint: fingerprint, Metadata: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := o.CompleteDiscoveryRun(ctx, tenantA, store.DiscoveryRun{ID: runID, TenantID: tenantA, SourceID: sourceID, Status: "succeeded", Targets: 1, Discovered: 1}); err != nil {
		t.Fatal(err)
	}
	status("served at an address", "active")
}

// A scan runs beside issuance. Its events may reach the read model after those of a certificate
// that was recorded later, and that asks for no rebuild: a scan's own events write no certificate.
func TestScanEventsProjectAfterALaterCertificate(t *testing.T) {
	s, log, projector := recordingSpine(t)
	ctx := t.Context()
	o := orchestrator.NewOrchestrator(log, s, nil)
	const sourceID, runID = "44444444-4444-4444-8444-444444444411", "44444444-4444-4444-8444-444444444412"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: tenantA, Kind: "network", Name: "office",
			Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenantA, SourceID: sourceID, Status: "running", RequestedBy: "test", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	appendOnly := func(eventType string, version int, payload any) events.Event {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(ctx, events.Event{Type: eventType, SchemaVersion: version, TenantID: tenantA, Data: raw})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	finding := appendOnly(projections.EventDiscoveryFindingRecorded, 1, projections.DiscoveryFindingRecorded{
		ID: "44444444-4444-4444-8444-444444444413", RunID: runID, SourceID: sourceID, Kind: "x509_certificate", Ref: "203.0.113.6:443",
		Provenance: "network:203.0.113.6:443", Fingerprint: strings.Repeat("a", 64), Metadata: json.RawMessage(`{}`)})
	completed := appendOnly(projections.EventDiscoveryRunCompleted, projections.DiscoveryDiagnosticsSchemaVersion,
		projections.DiscoveryRunCompleted{ID: runID, Status: "succeeded", Targets: 1, Discovered: 1})
	if _, err := o.RecordCertificate(ctx, tenantA, store.Certificate{
		Subject: "CN=later.example.test", SANs: []string{"later.example.test"}, Fingerprint: strings.Repeat("b", 64), Source: "import",
	}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []events.Event{finding, completed} {
		if err := projector.Apply(ctx, ev); err != nil {
			t.Fatalf("%s after a later certificate: %v", ev.Type, err)
		}
	}
}

// The certificates of the tenant's own CA hierarchy are no strangers in a chain file or a trust
// store, and what a person decided about one stays.
func TestOwnAuthoritiesInFilesAreClaimed(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const id = "44444444-4444-4444-8444-444444444484"
	if err := s.UpsertAgent(ctx, store.Agent{ID: id, TenantID: tenantA, Name: "web-9", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	o := orchestrator.NewOrchestrator(log, s, nil)
	if err := o.RegisterTenant(ctx, tenantA, "Scan customer", "register"); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "Own Issuing CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO ca_authorities (id, tenant_id, common_name, kind, status, certificate_pem)
			VALUES ('0a0a0a0a-0000-4000-8000-000000000001', $1, 'Own Issuing CA', 'intermediate', 'active', $2)`, tenantA, string(crypto.EncodeCertificatePEM(der)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	own, stranger := crypto.SHA256Hex(der), strings.Repeat("e", 64)
	if _, _, _, err := o.RecordAgentInventory(ctx, tenantA, "web-9", id, "filesystem", []store.DiscoveryFinding{
		{Kind: "x509_certificate", Ref: "/etc/nginx/chain.pem", Fingerprint: own, Metadata: json.RawMessage(`{}`)},
		{Kind: "x509_certificate", Ref: "/etc/nginx/other.pem", Fingerprint: stranger, Metadata: json.RawMessage(`{}`)},
	}); err != nil {
		t.Fatal(err)
	}
	for fingerprint, want := range map[string]discovery.TriageStatus{own: discovery.TriageManaged, stranger: discovery.TriageUnmanaged} {
		var status, reason string
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT triage_status, triage_reason FROM discovery_findings WHERE tenant_id = $1 AND fingerprint = $2`, tenantA, fingerprint).Scan(&status, &reason)
		}); err != nil {
			t.Fatal(err)
		}
		if status != string(want) || (want == discovery.TriageManaged) != (reason == discovery.OwnAuthorityReason) {
			t.Errorf("finding %s…: %q %q, want %q", fingerprint[:8], status, reason, want)
		}
	}
}

// The states "not found" and "trust anchor" are a function of the events: a read model that is
// rebuilt from the log, without the rows that the live projection wrote, holds the same statuses.
func TestCertificateStatesNotFoundAndTrustAnchorSurviveReplay(t *testing.T) {
	s, log, projector := recordingSpine(t)
	ctx := t.Context()
	o := orchestrator.NewOrchestrator(log, s, nil)
	const agent, host = "44444444-4444-4444-8444-444444444491", "web-replay"
	beat, err := json.Marshal(projections.AgentHeartbeat{ID: agent, Agent: host, Version: "test", Status: "active", Roles: []string{"host"}})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := log.Append(ctx, events.Event{TenantID: tenantA, Type: projections.EventAgentHeartbeat, Data: beat})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, registered); err != nil {
		t.Fatal(err)
	}
	meta := func(subject string) json.RawMessage {
		raw, err := json.Marshal(map[string]string{
			"subject": subject, "issuer": subject, "serial": "03", "key_algorithm": "ECDSA",
			"not_before": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "not_after": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	gone, root := strings.Repeat("a", 64), strings.Repeat("b", 64)
	scope := strings.Repeat("c", 64)
	scan := func(run string, rows ...store.DiscoveryFinding) {
		t.Helper()
		if _, _, _, err := o.RecordAgentInventoryWithCoverage(ctx, tenantA, host, agent, "filesystem", rows,
			orchestrator.InventoryCoverage{FilesystemScope: scope}); err != nil {
			t.Fatalf("scan %s: %v", run, err)
		}
	}
	scan("first", store.DiscoveryFinding{Kind: "x509_certificate", Ref: "/etc/ssl/gone.pem", Fingerprint: gone, Metadata: meta("CN=gone.example.test")})
	scan("second")
	if _, _, _, err := o.RecordAgentInventory(ctx, tenantA, host, agent, "trust-store",
		[]store.DiscoveryFinding{{Kind: "trust-store", Ref: "system:Replay Root", Fingerprint: root, Metadata: meta("CN=Replay Root")}}); err != nil {
		t.Fatal(err)
	}
	statuses := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, fingerprint := range []string{gone, root} {
			got, err := s.GetCertificateByFingerprint(ctx, tenantA, fingerprint)
			if err != nil {
				t.Fatalf("certificate %s…: %v", fingerprint[:8], err)
			}
			out[fingerprint] = got.Status
		}
		return out
	}
	live := statuses()
	if live[gone] != store.CertificateNotFound || live[root] != store.CertificateTrustAnchor {
		t.Fatalf("live statuses %v, want the first not found and the root a trust anchor", live)
	}
	if err := projector.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if replayed := statuses(); replayed[gone] != live[gone] || replayed[root] != live[root] {
		t.Fatalf("after a rebuild from the log the statuses are %v, were %v", replayed, live)
	}
}
