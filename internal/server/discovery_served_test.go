// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/sshtestserver"
)

// A name belongs to one source: creating the same again returns it, creating something else
// under its name is refused and names it, and a change keeps its id.
func TestServedDiscoverySourceUpsertRetryKeepsTenantNameIdentity(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/discovery/segments", tok,
		"discovery-name-upsert-segment", map[string]any{
			"name": "retry-segment", "ranges": []string{"first.example.test", "second.example.test"}, "staleness_hours": 24,
		})
	if status != http.StatusCreated {
		t.Fatalf("declare retry segment: status %d body %s", status, body)
	}

	const sources = "/api/v1/discovery/sources"
	save := func(method, path, idem, target string, want int) (id string, answer string) {
		t.Helper()
		status, body := secretsReqKey(t, h, method, path, tok, idem, map[string]any{
			"name": "retry-safe-source",
			"kind": "network",
			"config": map[string]any{
				"targets": []string{target},
				"segment": "retry-segment",
			},
		})
		if status != want {
			t.Fatalf("%s discovery source for %s: status %d, want %d, body %s", method, target, status, want, body)
		}
		var source struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &source); err != nil {
			t.Fatal(err)
		}
		return source.ID, string(body)
	}

	const first, second = "first.example.test:443", "second.example.test:443"
	id, _ := save(http.MethodPost, sources, "discovery-name-first", first, http.StatusCreated)
	if again, _ := save(http.MethodPost, sources, "discovery-name-again", first, http.StatusCreated); id == "" || again != id {
		t.Fatalf("the same source created twice has the ids %q and %q", id, again)
	}
	if _, refusal := save(http.MethodPost, sources, "discovery-name-second", second, http.StatusConflict); !strings.Contains(refusal, id) {
		t.Fatalf("the refusal does not name the source to update: %s", refusal)
	}
	if changed, answer := save(http.MethodPut, sources+"/"+id, "discovery-name-change", second, http.StatusOK); changed != id || !strings.Contains(answer, second) {
		t.Fatalf("the change of source %s answered %s", id, answer)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/sources?limit=10", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list discovery sources: status %d body %s", status, body)
	}
	var listed struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Items) != 1 || listed.Items[0].ID != id {
		t.Fatalf("same tenant/name produced duplicate sources: %+v", listed.Items)
	}
}

// TestServedDiscoveryNetworkScanEndToEnd is the JOURNEY-001 proof: the assembled
// control plane serves discovery source/run/finding APIs, queues scan execution
// through the outbox, records findings through projected events, and feeds the
// certificate inventory. On the pre-wiring tree the first POST is a 404 because
// discovery existed only as library code.
func TestServedDiscoveryNetworkScanEndToEnd(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(tlsSrv.Close)
	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse test TLS URL: %v", err)
	}

	h := newDiscoveryRelayHarness(t, "loopback-tls")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read")

	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "loopback-tls",
		"kind": "network",
		"config": map[string]any{
			"targets":        []string{u.Host},
			"allow_loopback": true,
			"segment":        "loopback-tls",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID       string          `json:"id"`
		TenantID string          `json:"tenant_id"`
		Kind     string          `json:"kind"`
		Config   json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	if source.ID == "" || source.TenantID != h.tenant || source.Kind != "network" {
		t.Fatalf("bad source response: %+v", source)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		SourceID string `json:"source_id"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.SourceID != source.ID || queued.Status != "queued" {
		t.Fatalf("bad queued run: %+v", queued)
	}

	executeNextDiscoveryRelayJob(t, h)

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get discovery run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 1 || completed.Failed != 0 {
		t.Fatalf("completed run = %+v, want one successful discovery", completed)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list discovery findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string `json:"kind"`
			Ref         string `json:"ref"`
			Provenance  string `json:"provenance"`
			Fingerprint string `json:"fingerprint"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("findings count = %d body %s, want 1", len(findings.Items), body)
	}
	if f := findings.Items[0]; f.Kind != "x509_certificate" || f.Ref != u.Host || f.Fingerprint == "" || !strings.Contains(f.Provenance, "network") {
		t.Fatalf("bad finding: %+v", f)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/certificates", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list certificates: status %d body %s", status, body)
	}
	var certs struct {
		Items []struct {
			DeploymentLocation string `json:"deployment_location"`
			Source             string `json:"source"`
			Fingerprint        string `json:"fingerprint"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &certs); err != nil {
		t.Fatalf("decode certificates: %v (%s)", err, body)
	}
	if len(certs.Items) != 1 || certs.Items[0].DeploymentLocation != u.Host || certs.Items[0].Source != "discovery:network" || certs.Items[0].Fingerprint == "" {
		t.Fatalf("inventory was not populated from discovery: %+v", certs.Items)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "certificate.recorded"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; discovery is not fully event-sourced", eventType)
		}
	}
}

func TestServedSSHHostKeyDiscoveryEndToEnd(t *testing.T) {
	sshSrv, err := sshtestserver.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sshSrv.Close)

	h := newDiscoveryRelayHarness(t, "loopback-ssh")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "nhi:read")

	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "loopback-ssh",
		"kind": "ssh",
		"config": map[string]any{
			"targets":        []string{sshSrv.Addr()},
			"allow_loopback": true,
			"segment":        "loopback-ssh",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create ssh discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID       string          `json:"id"`
		TenantID string          `json:"tenant_id"`
		Kind     string          `json:"kind"`
		Config   json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode ssh source: %v (%s)", err, body)
	}
	if source.ID == "" || source.TenantID != h.tenant || source.Kind != "ssh" {
		t.Fatalf("bad ssh source response: %+v", source)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start ssh discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		SourceID string `json:"source_id"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued ssh run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.SourceID != source.ID || queued.Status != "queued" {
		t.Fatalf("bad queued ssh run: %+v", queued)
	}

	executeNextDiscoveryRelayJob(t, h)

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get ssh discovery run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
		Rejected   int    `json:"rejected"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed ssh run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 1 || completed.Failed != 0 || completed.Rejected != 0 {
		t.Fatalf("completed ssh run = %+v, want one successful discovery", completed)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list ssh discovery findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string          `json:"kind"`
			Ref         string          `json:"ref"`
			Provenance  string          `json:"provenance"`
			Fingerprint string          `json:"fingerprint"`
			Metadata    json.RawMessage `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode ssh findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("ssh findings count = %d body %s, want 1", len(findings.Items), body)
	}
	finding := findings.Items[0]
	if finding.Kind != "ssh_key" || finding.Ref != sshSrv.Addr() || finding.Fingerprint != sshSrv.FingerprintSHA256() || !strings.Contains(finding.Provenance, "ssh:ssh-host-probe") {
		t.Fatalf("bad ssh finding: %+v", finding)
	}
	bodyText := strings.ToLower(string(body))
	for _, forbidden := range []string{
		"private key",
		"begin openssh private key",
		"-----begin private key-----",
		"-----begin rsa private key-----",
		"-----begin ec private key-----",
	} {
		if strings.Contains(bodyText, forbidden) {
			t.Fatalf("ssh finding leaked key material marker %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(string(finding.Metadata), `"key_material_present":false`) {
		t.Fatalf("ssh finding metadata must prove metadata-only storage: %s", finding.Metadata)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/nhi/inventory", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list NHI inventory after ssh discovery: status %d body %s", status, body)
	}
	if !strings.Contains(string(body), `"kind":"ssh_key"`) || !strings.Contains(string(body), sshSrv.FingerprintSHA256()) {
		t.Fatalf("NHI inventory did not include SSH discovery finding: %s", body)
	}

	time.Sleep(50 * time.Millisecond)
	if sshSrv.AuthAttempted() {
		t.Fatal("SSH discovery probe attempted authentication; host-key discovery must be non-invasive")
	}
	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.run.started", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; SSH discovery is not fully event-sourced", eventType)
		}
	}
}

func TestServedContinuousMonitoringCentralizedInventoryCAPDISC06(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(tlsSrv.Close)
	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse test TLS URL: %v", err)
	}

	h := newDiscoveryRelayHarness(t, "loopback-continuous")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read")

	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "loopback-continuous",
		"kind": "network",
		"config": map[string]any{
			"targets":        []string{u.Host},
			"allow_loopback": true,
			"segment":        "loopback-continuous",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/schedules", tok, map[string]any{
		"source_id":        source.ID,
		"name":             "loopback-continuous-every-5m",
		"interval_seconds": 300,
		"enabled":          true,
	})
	if status != http.StatusCreated {
		t.Fatalf("create discovery schedule: status %d body %s", status, body)
	}
	var schedule struct {
		ID              string `json:"id"`
		IntervalSeconds int    `json:"interval_seconds"`
		Enabled         bool   `json:"enabled"`
	}
	if err := json.Unmarshal(body, &schedule); err != nil {
		t.Fatalf("decode schedule: %v (%s)", err, body)
	}
	if schedule.ID == "" || schedule.IntervalSeconds != 300 || !schedule.Enabled {
		t.Fatalf("bad schedule: %+v", schedule)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id":   source.ID,
		"schedule_id": schedule.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start scheduled discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID         string  `json:"id"`
		SourceID   string  `json:"source_id"`
		ScheduleID *string `json:"schedule_id"`
		Status     string  `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.SourceID != source.ID || queued.ScheduleID == nil || *queued.ScheduleID != schedule.ID || queued.Status != "queued" {
		t.Fatalf("bad queued scheduled run: %+v", queued)
	}

	executeNextDiscoveryRelayJob(t, h)

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/monitoring", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("continuous monitoring inventory = %d body %s, want 200", status, body)
	}
	var got struct {
		RepositoryPath string `json:"repository_path"`
		FindingsPath   string `json:"findings_path"`
		Summary        struct {
			SourceCount               int `json:"source_count"`
			ScheduledSourceCount      int `json:"scheduled_source_count"`
			ActiveMonitoringCount     int `json:"active_monitoring_count"`
			RunCount                  int `json:"run_count"`
			CompletedRunCount         int `json:"completed_run_count"`
			FindingCount              int `json:"finding_count"`
			CertificateInventoryCount int `json:"certificate_inventory_count"`
		} `json:"summary"`
		Sources []struct {
			SourceID                  string `json:"source_id"`
			Kind                      string `json:"kind"`
			Name                      string `json:"name"`
			Scheduled                 bool   `json:"scheduled"`
			ScheduleID                string `json:"schedule_id"`
			MonitoringIntervalSeconds int    `json:"monitoring_interval_seconds"`
			LastRunID                 string `json:"last_run_id"`
			LastRunStatus             string `json:"last_run_status"`
			FindingCount              int    `json:"finding_count"`
			CertificateInventoryCount int    `json:"certificate_inventory_count"`
			RepositoryPath            string `json:"repository_path"`
			FindingsPath              string `json:"findings_path"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode monitoring inventory: %v (%s)", err, body)
	}
	if got.RepositoryPath != "/api/v1/certificates" || got.FindingsPath != "/api/v1/discovery/findings" {
		t.Fatalf("bad repository paths: %+v", got)
	}
	if got.Summary.SourceCount != 1 || got.Summary.ScheduledSourceCount != 1 || got.Summary.ActiveMonitoringCount != 1 ||
		got.Summary.RunCount != 1 || got.Summary.CompletedRunCount != 1 || got.Summary.FindingCount != 1 ||
		got.Summary.CertificateInventoryCount != 1 {
		t.Fatalf("bad monitoring summary: %+v", got.Summary)
	}
	if len(got.Sources) != 1 {
		t.Fatalf("monitoring source count = %d body %s, want 1", len(got.Sources), body)
	}
	row := got.Sources[0]
	if row.SourceID != source.ID || row.Kind != "network" || row.Name != "loopback-continuous" || !row.Scheduled ||
		row.ScheduleID != schedule.ID || row.MonitoringIntervalSeconds != 300 || row.LastRunID != queued.ID ||
		row.LastRunStatus != "succeeded" || row.FindingCount != 1 || row.CertificateInventoryCount != 1 ||
		row.RepositoryPath != "/api/v1/certificates" || !strings.Contains(row.FindingsPath, queued.ID) {
		t.Fatalf("bad monitoring source row: %+v", row)
	}
}

func TestServedEstateWideCertificateExpiryHealthCAPDISC07(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(tlsSrv.Close)
	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse test TLS URL: %v", err)
	}

	h := newDiscoveryRelayHarness(t, "loopback-health")
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "discovery:read", "discovery:write")

	importedPEM := servedHealthLeafPEM(t, h.servedHarness, "imported-edge.example", 48*time.Hour)
	ingestServedHealthCertificate(t, h.servedHarness, tok, "cap-disc-07-imported", importedPEM, "import", "f5:/Common/imported-edge")
	// An import can no longer claim the "issued" label, so the issued row comes
	// from the recording path issuance itself uses.
	issueCTFixtureCertificate(t, h.servedHarness, "issued-api.example")

	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "loopback-health",
		"kind": "network",
		"config": map[string]any{
			"targets":        []string{u.Host},
			"allow_loopback": true,
			"segment":        "loopback-health",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create health discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode health source: %v (%s)", err, body)
	}
	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start health discovery run: status %d body %s", status, body)
	}
	executeNextDiscoveryRelayJob(t, h)

	status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/certificates/health", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get certificate health: status %d body %s", status, body)
	}
	var health struct {
		InventoryPath string `json:"inventory_path"`
		ExpiringPath  string `json:"expiring_path"`
		Summary       struct {
			Total               int    `json:"total"`
			Expiring7d          int    `json:"expiring_7d"`
			Expiring30d         int    `json:"expiring_30d"`
			ExternalSourceCount int    `json:"external_source_count"`
			ImportedCount       int    `json:"imported_count"`
			DiscoveredCount     int    `json:"discovered_count"`
			Health              string `json:"health"`
		} `json:"summary"`
		SourceBreakdown []struct {
			Source      string `json:"source"`
			Count       int    `json:"count"`
			External    bool   `json:"external"`
			Expiring30d int    `json:"expiring_30d"`
		} `json:"source_breakdown"`
		Expiring []struct {
			Subject          string `json:"subject"`
			Source           string `json:"source"`
			DaysRemaining    int    `json:"days_remaining"`
			ExternallyIssued bool   `json:"externally_issued"`
		} `json:"expiring"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decode certificate health: %v (%s)", err, body)
	}
	if health.InventoryPath != "/api/v1/certificates" || !strings.HasPrefix(health.ExpiringPath, "/api/v1/certificates?expiring_before=") {
		t.Fatalf("health paths do not point back to served inventory: %+v", health)
	}
	if health.Summary.Total < 3 || health.Summary.Expiring7d < 1 || health.Summary.Expiring30d < 2 {
		t.Fatalf("health summary missed estate-wide expiry counts: %+v", health.Summary)
	}
	if health.Summary.ExternalSourceCount < 2 || health.Summary.ImportedCount < 1 || health.Summary.DiscoveredCount < 1 {
		t.Fatalf("health summary did not include imported/discovered external certs: %+v", health.Summary)
	}
	if health.Summary.Health == "" || health.Summary.Health == "ok" {
		t.Fatalf("health should flag the near-expiry estate, got %+v", health.Summary)
	}
	seen := map[string]bool{}
	for _, row := range health.SourceBreakdown {
		seen[row.Source] = true
		if (row.Source == "import" || strings.HasPrefix(row.Source, "discovery:")) && (!row.External || row.Count == 0) {
			t.Fatalf("external source row not marked external: %+v", row)
		}
	}
	for _, source := range []string{"issued", "import", "discovery:network"} {
		if !seen[source] {
			t.Fatalf("health source breakdown missing %q in %+v", source, health.SourceBreakdown)
		}
	}
	foundExternalSoon := false
	for _, item := range health.Expiring {
		if item.Source == "import" && item.ExternallyIssued && item.DaysRemaining <= 2 {
			foundExternalSoon = true
		}
	}
	if !foundExternalSoon {
		t.Fatalf("health expiring list did not surface the near-expiry imported certificate: %+v", health.Expiring)
	}
}

func TestServedDiscoveryNetworkScanBlocksReservedTargets(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "blocked-network-targets")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	// Keep the declared-denominator boundary honest: these destinations are in
	// scope for this test, while the independent relay safety policy must still
	// refuse connections to loopback, link-local, and RFC1918 addresses.
	status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/segments", tok,
		"blocked-network-targets-segment", map[string]any{
			"name": "blocked-network-targets",
			"ranges": []string{
				"127.0.0.1",
				"169.254.169.254",
				"10.0.0.0",
			},
			"staleness_hours": 24,
		})
	if status != http.StatusCreated {
		t.Fatalf("declare blocked-target discovery segment: status %d body %s", status, body)
	}

	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "blocked-network-targets",
		"kind": "network",
		"config": map[string]any{
			"targets": []string{
				"127.0.0.1:443",
				"169.254.169.254:443",
				"10.0.0.0:443",
			},
			"segment": "blocked-network-targets",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v", err)
	}
	status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start discovery run: status %d body %s", status, body)
	}
	report := executeNextDiscoveryRelayJob(t, h)
	if report.Blocked != 3 || report.Discovered != 0 {
		t.Fatalf("reserved targets were not refused by relay scanner: %+v", report)
	}
}

// TestServedCrossSurfaceNHIDiscoveryCAPNHI01EndToEnd is the COMPETE-001 proof:
// CAP-NHI-01 is served through the same tenant-scoped discovery source/run/finding
// path as certificate discovery, but for metadata-only non-human identity
// observations across IdP, cloud, SaaS, on-prem, code, and CI surfaces.
func TestServedCrossSurfaceNHIDiscoveryCAPNHI01EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "nhi-cross-surface",
		"kind": "nhi_cross_surface",
		"config": map[string]any{
			"observations": []map[string]any{
				{"surface": "idp", "system": "okta", "external_id": "app/payments", "principal": "payments-api", "owner": "platform", "credential_kind": "oauth_client", "scopes": []string{"payments.read"}}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
				{"surface": "cloud", "system": "aws-iam", "external_id": "role/payments-prod", "principal": "arn:aws:iam::111111111111:role/payments-prod", "owner": "platform", "credential_kind": "role"},
				{"surface": "saas", "system": "github", "external_id": "app/installations/42", "principal": "payments-ci-app", "owner": "devex", "credential_kind": "github_app"}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
				{"surface": "on_prem", "system": "ldap", "external_id": "svc-payments", "principal": "svc-payments", "owner": "identity", "credential_kind": "service_account"},
				{"surface": "code", "system": "github-code-search", "external_id": "repo/payments/path/deploy.yaml", "principal": "payments-deploy-key", "owner": "devex", "credential_kind": "deploy_key"},
				{"surface": "ci", "system": "github-actions", "external_id": "repo/payments/env/prod", "principal": "payments-ci-token", "owner": "devex", "credential_kind": "workflow_identity"},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create cross-surface NHI source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "nhi_cross_surface" {
		t.Fatalf("bad NHI source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start cross-surface NHI run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain NHI discovery outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get cross-surface NHI run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 6 || completed.Discovered != 6 || completed.Failed != 0 {
		t.Fatalf("completed run = %+v, want six successful NHI observations", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list NHI discovery findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode NHI findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 6 {
		t.Fatalf("findings count = %d body %s, want 6", len(findings.Items), body)
	}
	surfaces := map[string]bool{}
	for _, f := range findings.Items {
		if f.Kind != "non_human_identity" || f.Ref == "" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "nhi_cross_surface:") {
			t.Fatalf("bad NHI finding: %+v", f)
		}
		if f.RiskScore <= 0 {
			t.Fatalf("NHI finding should carry risk score: %+v", f)
		}
		surface, _ := f.Metadata["surface"].(string)
		surfaces[surface] = true
	}
	for _, surface := range []string{"idp", "cloud", "saas", "on_prem", "code", "ci"} {
		if !surfaces[surface] {
			t.Fatalf("surface %q was not represented in findings: %+v", surface, surfaces)
		}
	}
	if strings.Contains(string(body), "raw-value") || strings.Contains(string(body), "client_secret") {
		t.Fatalf("NHI discovery findings leaked inline credential material: %s", body)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; NHI discovery is not fully event-sourced", eventType)
		}
	}
}

// TestServedShadowUnmanagedNHIDetectionCAPNHI05EndToEnd is the COMPETE-060
// proof: CAP-NHI-05 has a named served posture surface for shadow/unmanaged
// external NHIs. It reads the tenant discovery projection, excludes findings
// already claimed as managed, and returns metadata-only evidence references.
func TestServedShadowUnmanagedNHIDetectionCAPNHI05EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "nhi:read")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "cap-nhi-05-shadow",
		"kind": "nhi_cross_surface",
		"config": map[string]any{
			"observations": []map[string]any{
				{"surface": "idp", "system": "okta", "external_id": "app/payments", "principal": "payments-api", "owner": "platform", "credential_kind": "oauth_client", "scopes": []string{"payments.read"}}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
				{"surface": "cloud", "system": "aws-iam", "external_id": "access-key/AKIASHADOW", "principal": "shadow-cloud-key", "credential_kind": "api_key", "scopes": []string{"s3:*", "iam:read"}},
				{"surface": "saas", "system": "github", "external_id": "user/legacy-bot/pat", "principal": "legacy-bot-token", "credential_kind": "personal_access_token"},
				{"surface": "on_prem", "system": "ldap", "external_id": "svc-legacy", "principal": "svc-legacy", "owner": "identity", "credential_kind": "service_account"},
				{"surface": "code", "system": "github-code-search", "external_id": "repo/payments/path/deploy.yaml", "principal": "payments-deploy-key", "owner": "devex", "credential_kind": "ssh_key"},
				{"surface": "ci", "system": "github-actions", "external_id": "repo/payments/env/prod", "principal": "payments-ci-token", "credential_kind": "workflow_token", "scopes": []string{"repo", "workflow", "packages", "admin:org"}},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create shadow NHI source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start shadow NHI run: status %d body %s", status, body)
	}
	var queued struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain shadow NHI run: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list shadow NHI findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			ID  string `json:"id"`
			Ref string `json:"ref"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode shadow findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 6 {
		t.Fatalf("shadow findings count = %d body %s, want 6", len(findings.Items), body)
	}
	var managedFindingID string
	for _, finding := range findings.Items {
		if finding.Ref == "payments-api" {
			managedFindingID = finding.ID
			break
		}
	}
	if managedFindingID == "" {
		t.Fatalf("could not find managed seed finding in %+v", findings.Items)
	}
	headBeforeInvalidClaim, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/findings/"+managedFindingID+"/claim", tok,
		map[string]any{"managed_identity_id": "not-a-uuid", "reason": "invalid claim must not enter the event log"})
	if status != http.StatusBadRequest {
		t.Fatalf("invalid claim status %d, want 400: %s", status, body)
	}
	if headAfter, err := h.log.LastSequence(t.Context()); err != nil || headAfter != headBeforeInvalidClaim {
		t.Fatalf("invalid claim appended an event: head %d -> %d, err %v", headBeforeInvalidClaim, headAfter, err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/findings/"+managedFindingID+"/claim", tok, map[string]any{
		"managed_identity_id": "11111111-1111-4111-8111-111111111111",
		"reason":              "already registered identity",
		"owner":               "platform",
		"tags":                []string{"managed"},
	})
	if status != http.StatusOK {
		t.Fatalf("claim managed NHI finding: status %d body %s", status, body)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/nhi/posture/shadow", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list shadow NHI posture: status %d body %s", status, body)
	}
	var posture struct {
		Capability string `json:"capability"`
		Summary    struct {
			TotalAnalyzed int            `json:"total_analyzed"`
			Findings      int            `json:"findings"`
			Unmanaged     int            `json:"unmanaged"`
			Unregistered  int            `json:"unregistered"`
			Ownerless     int            `json:"ownerless"`
			High          int            `json:"high"`
			KindCounts    map[string]int `json:"kind_counts"`
			SurfaceCounts map[string]int `json:"surface_counts"`
		} `json:"summary"`
		Findings []struct {
			FindingID         string   `json:"finding_id"`
			Kind              string   `json:"kind"`
			Ref               string   `json:"ref"`
			Surface           string   `json:"surface"`
			TriageStatus      string   `json:"triage_status"`
			ManagedIdentityID string   `json:"managed_identity_id"`
			OwnerStatus       string   `json:"owner_status"`
			Severity          string   `json:"severity"`
			Recommendation    string   `json:"recommendation"`
			EvidenceRefs      []string `json:"evidence_refs"`
		} `json:"findings"`
		RecommendedActions []string `json:"recommended_actions"`
		EvidenceRefs       []string `json:"evidence_refs"`
	}
	if err := json.Unmarshal(body, &posture); err != nil {
		t.Fatalf("decode shadow posture: %v (%s)", err, body)
	}
	if posture.Capability != "CAP-NHI-05" {
		t.Fatalf("capability = %q, want CAP-NHI-05", posture.Capability)
	}
	if posture.Summary.TotalAnalyzed != 6 || posture.Summary.Findings != 5 || posture.Summary.Unmanaged != 5 || posture.Summary.Unregistered != 5 || posture.Summary.Ownerless < 2 {
		t.Fatalf("shadow summary = %+v, want claimed row excluded and shadow ownerless rows counted", posture.Summary)
	}
	if posture.Summary.KindCounts["token"] == 0 || posture.Summary.KindCounts["api_key"] == 0 || posture.Summary.SurfaceCounts["ci"] == 0 || posture.Summary.SurfaceCounts["cloud"] == 0 {
		t.Fatalf("shadow posture did not enumerate kind/surface denominator: %+v/%+v", posture.Summary.KindCounts, posture.Summary.SurfaceCounts)
	}
	if len(posture.RecommendedActions) < 3 || len(posture.EvidenceRefs) == 0 {
		t.Fatalf("shadow posture lacks recommended actions or top-level evidence: %+v", posture)
	}
	seenShadowToken := false
	for _, finding := range posture.Findings {
		if finding.FindingID == managedFindingID || finding.ManagedIdentityID != "" {
			t.Fatalf("managed finding leaked into shadow posture: %+v", finding)
		}
		if finding.Ref == "payments-ci-token" {
			seenShadowToken = true
			if finding.OwnerStatus != "ownerless" || finding.Severity == "" || finding.Recommendation == "" {
				t.Fatalf("shadow token finding lacks ownerless severity/recommendation: %+v", finding)
			}
			refs := strings.Join(finding.EvidenceRefs, ",")
			if !strings.Contains(refs, "discovery.finding:") || !strings.Contains(refs, "metadata:surface") {
				t.Fatalf("shadow finding evidence refs = %q, want file-free projection metadata refs", refs)
			}
		}
	}
	if !seenShadowToken {
		t.Fatalf("shadow posture did not include ownerless CI token: %+v", posture.Findings)
	}
	bodyText := strings.ToLower(string(body))
	for _, forbidden := range []string{"raw-value", "client_secret", "secret_value"} {
		if strings.Contains(bodyText, forbidden) {
			t.Fatalf("shadow posture leaked credential material marker %q: %s", forbidden, body)
		}
	}
	t.Run("reviewed finding claims", func(t *testing.T) {
		reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "payments-reviewer", "discovery:read", "discovery:write", "identities:read", "identities:write", "owners:write")
		owner := servedCreateID(t, h, reviewer, "review-scope-owner", "/api/v1/owners", map[string]any{"kind": "team", "name": "Payments operator"})
		identity := servedCreateID(t, h, reviewer, "review-scope-identity", "/api/v1/identities", map[string]any{"kind": "workload_identity", "name": "Payments client", "owner_id": owner})
		var other string
		for _, item := range findings.Items {
			if item.ID != managedFindingID {
				other = item.ID
				break
			}
		}
		if other == "" {
			t.Fatal("expected another unmanaged finding")
		}
		path := "/api/v1/discovery/findings/" + other + "/claim"
		input := map[string]any{"expected_run_id": queued.ID, "managed_identity_id": identity, "reason": "The platform team manages this workload."}
		if code, _ := doBearer(t, h.ts, http.MethodPost, path, tok, "no-identity-read", input); code != http.StatusForbidden {
			t.Fatalf("identity privilege check HTTP %d", code)
		}
		headers := map[string]string{"Idempotency-Key": "claim-reviewed-finding", "X-Trstctl-Expected-Subject": "payments-reviewer"}
		input["expected_run_id"] = source.ID
		if code, _ := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, reviewer, headers, input); code != http.StatusConflict {
			t.Fatalf("replaced observation HTTP %d", code)
		}
		headers["Idempotency-Key"] = "claim-fresh-run"
		input["expected_run_id"] = queued.ID
		code, receipt := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, reviewer, headers, input)
		var result struct {
			ID                string
			ManagedIdentityID string `json:"managed_identity_id"`
			TriageStatus      string `json:"triage_status"`
		}
		if code != http.StatusOK || json.Unmarshal(receipt, &result) != nil || result.ID != other || result.ManagedIdentityID != identity || result.TriageStatus != "managed" {
			t.Fatalf("reviewed mapping or receipt differs, HTTP %d", code)
		}
		if code, again := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, reviewer, headers, input); code != http.StatusOK || string(again) != string(receipt) {
			t.Fatalf("reviewed replay HTTP %d", code)
		}
		headers["X-Trstctl-Expected-Subject"] = "other-reviewer"
		if code, _ := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, reviewer, headers, input); code != http.StatusConflict {
			t.Fatalf("reviewer changed before replay HTTP %d", code)
		}
		headers["X-Trstctl-Expected-Subject"] = "payments-reviewer"
		headers["Idempotency-Key"] = "unrelated-identity"
		if code, _ := servedMutationRequestWithHeaders(t, h, http.MethodPost, "/api/v1/discovery/findings/"+managedFindingID+"/claim", reviewer, headers, input); code != http.StatusConflict {
			t.Fatalf("competing identity claim HTTP %d", code)
		}
	})

}

// TestServedUnifiedNHIInventoryCAPNHI02EndToEnd is the COMPETE-030 proof:
// CAP-NHI-02 is not just an identities-page rollup. The served inventory API
// must merge first-party identities/certificates/API tokens with metadata-only
// cross-surface findings for service accounts, API keys, OAuth apps, tokens/PATs,
// secrets, IAM roles, SSH keys, webhooks, and workload IDs.
func TestServedUnifiedNHIInventoryCAPNHI02EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:write", "identities:write", "certs:issue", "certs:read",
		"access:write", "access:read", "discovery:read", "discovery:write",
		"nhi:read",
	)

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
		"kind": "workload",
		"name": "cap-nhi-02-owner",
	})
	if status != http.StatusCreated {
		t.Fatalf("create owner: status %d body %s", status, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil {
		t.Fatalf("decode owner: %v (%s)", err, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{
		"kind":     "x509_certificate",
		"name":     "cap-nhi-02.served.test",
		"owner_id": owner.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("create certificate identity: status %d body %s", status, body)
	}
	var identity struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &identity); err != nil {
		t.Fatalf("decode identity: %v (%s)", err, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", tok, map[string]any{
		"to":     "issued",
		"reason": "CAP-NHI-02 issued certificate inventory seed",
	})
	if status != http.StatusOK {
		t.Fatalf("issue certificate identity: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain certificate issuance: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/access/api-tokens", tok, map[string]any{
		"subject": "secrets-test",
		"scopes":  []string{"certs:read"},
	})
	if status != http.StatusCreated {
		t.Fatalf("create API token: status %d body %s", status, body)
	}
	var createdToken struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &createdToken); err != nil {
		t.Fatalf("decode API token: %v (%s)", err, body)
	}
	if createdToken.Token == "" {
		t.Fatalf("created API token response did not include one-time token material")
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "cap-nhi-02-cross-surface",
		"kind": "nhi_cross_surface",
		"config": map[string]any{
			"observations": []map[string]any{
				{"surface": "idp", "system": "okta", "external_id": "app/payments", "principal": "payments-oauth", "owner": "platform", "credential_kind": "oauth_app", "scopes": []string{"payments.read"}}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
				{"surface": "cloud", "system": "aws-iam", "external_id": "role/payments-prod", "principal": "arn:aws:iam::111111111111:role/payments-prod", "owner": "platform", "credential_kind": "iam_role"},
				{"surface": "saas", "system": "github", "external_id": "hooks/42", "principal": "payments-webhook", "owner": "devex", "credential_kind": "webhook"},
				{"surface": "on_prem", "system": "ldap", "external_id": "svc-payments", "principal": "svc-payments", "owner": "identity", "credential_kind": "service_account"},
				{"surface": "code", "system": "github-code-search", "external_id": "repo/payments/path/deploy.yaml", "principal": "payments-deploy-key", "owner": "devex", "credential_kind": "ssh_key"},
				{"surface": "ci", "system": "github-actions", "external_id": "repo/payments/env/prod", "principal": "payments-ci-pat", "owner": "devex", "credential_kind": "pat"},
				{"surface": "cloud", "system": "aws-iam", "external_id": "access-key/AKIAEXAMPLE", "principal": "payments-api-key", "owner": "platform", "credential_kind": "api_key"},
				{"surface": "saas", "system": "vault", "external_id": "secret/data/payments/db", "principal": "payments-db-secret", "owner": "platform", "credential_kind": "secret"},
				{"surface": "ci", "system": "github-actions", "external_id": "oidc/payments-deploy", "principal": "payments-workload-oidc", "owner": "devex", "credential_kind": "workload_identity"},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create cross-surface inventory source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start cross-surface inventory run: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain cross-surface inventory run: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/nhi/inventory", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list unified NHI inventory: status %d body %s", status, body)
	}
	var inventory struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Source      string         `json:"source"`
			DisplayName string         `json:"display_name"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
		Summary       map[string]int `json:"summary"`
		Coverage      []string       `json:"coverage"`
		RecordSummary struct {
			CountingMode            string `json:"counting_mode"`
			TotalRecords            int    `json:"total_records"`
			ManagedIdentityRecords  int    `json:"managed_identity_records"`
			CertificateRecords      int    `json:"certificate_records"`
			APITokenRecords         int    `json:"api_token_records"`
			AgentRecords            int    `json:"agent_records"`
			DiscoveryFindingRecords int    `json:"discovery_finding_records"`
		} `json:"record_summary"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil {
		t.Fatalf("decode unified NHI inventory: %v (%s)", err, body)
	}
	if len(inventory.Items) < 10 {
		t.Fatalf("inventory returned %d items, want first-party plus cross-surface NHI denominator: %s", len(inventory.Items), body)
	}
	seen := map[string]bool{}
	for _, item := range inventory.Items {
		if item.Kind == "" || item.Source == "" || item.DisplayName == "" {
			t.Fatalf("inventory item lacks normalized kind/source/display name: %+v", item)
		}
		seen[item.Kind] = true
	}
	for _, want := range []string{"certificate", "service_account", "api_key", "oauth_app", "token", "secret", "iam_role", "ssh_key", "webhook", "workload_identity"} {
		if !seen[want] {
			t.Fatalf("unified NHI inventory missing %s; seen=%+v body=%s", want, seen, body)
		}
		if inventory.Summary[want] == 0 {
			t.Fatalf("summary missing count for %s: %+v", want, inventory.Summary)
		}
	}
	if !containsString(inventory.Coverage, "personal_access_token") {
		t.Fatalf("coverage denominator does not enumerate personal_access_token: %+v", inventory.Coverage)
	}
	if inventory.RecordSummary.CountingMode != "durable_source_records_not_unique_credentials" {
		t.Fatalf("record summary counting mode = %q, want an explicit non-unique source-record denominator", inventory.RecordSummary.CountingMode)
	}
	if inventory.RecordSummary.TotalRecords != len(inventory.Items) {
		t.Fatalf("record summary total = %d, inventory rows = %d", inventory.RecordSummary.TotalRecords, len(inventory.Items))
	}
	if inventory.RecordSummary.ManagedIdentityRecords != 1 || inventory.RecordSummary.CertificateRecords != 1 {
		t.Fatalf("managed identity/certificate source counts do not match the issued cross-projection state: %+v", inventory.RecordSummary)
	}
	if inventory.RecordSummary.APITokenRecords < 2 || inventory.RecordSummary.DiscoveryFindingRecords != 9 || inventory.RecordSummary.AgentRecords != 0 {
		t.Fatalf("record summary does not explain its source-record denominator: %+v", inventory.RecordSummary)
	}
	if strings.Contains(string(body), createdToken.Token) {
		t.Fatalf("unified NHI inventory leaked one-time API token material: %s", body)
	}
}

// TestServedAPIKeyTokenPATDiscoveryCAPNHI04EndToEnd proves CAP-NHI-04 is
// served as estate-wide metadata-only API-key, token, and PAT discovery. The
// source config carries references, masked fingerprints, scope/expiry metadata,
// and evidence refs, never raw credential values.
func TestServedAPIKeyTokenPATDiscoveryCAPNHI04EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "nhi:read")

	const rawToken = "ghp_INLINE_TOKEN_SHOULD_NOT_BE_ACCEPTED" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "bad-token-inventory",
		"kind": "api_key",
		"config": map[string]any{
			"observations": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":         "saas",
					"system":          "github",
					"external_id":     "user/pat/bad",
					"principal":       "payments-ci",
					"credential_kind": "personal_access_token",
					"credential_ref":  "github:user/pat/bad",
					"token_value":     rawToken,
				},
			},
		},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("inline token source status = %d body %s, want 400", status, body)
	}
	if strings.Contains(string(body), rawToken) {
		t.Fatalf("inline token rejection leaked credential material: %s", body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "token-estate",
		"kind": "api_key",
		"config": map[string]any{
			"observations": []map[string]any{
				{
					"surface":            "cloud",
					"system":             "aws-iam",
					"external_id":        "access-key/AKIAEXAMPLE",
					"principal":          "arn:aws:iam::111111111111:user/payments-deploy",
					"owner":              "platform",
					"credential_kind":    "access_key",
					"credential_ref":     "aws-iam:111111111111:access-key/AKIAEXAMPLE",
					"masked_fingerprint": "sha256:aws-access-key-ref",
					"scopes":             []string{"iam:*"},
					"last_seen_at":       "2026-06-20T12:00:00Z",
					"rotation_age_days":  91,
					"evidence_refs":      []string{"aws-iam:credential-report/2026-06-20"},
					"privileged":         true,
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":            "saas",
					"system":             "github",
					"external_id":        "user/payments-ci/pat",
					"principal":          "payments-ci",
					"owner":              "devex",
					"credential_kind":    "personal_access_token",
					"credential_ref":     "github:user/payments-ci/pat",
					"masked_fingerprint": "sha256:github-pat-ref",
					"scopes":             []string{"repo", "workflow"},
					"last_seen_at":       "2026-06-21T08:30:00Z",
					"evidence_refs":      []string{"github:audit/pat-1"},
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":            "ci",
					"system":             "github-actions",
					"external_id":        "repo/payments/env/prod",
					"principal":          "payments-release",
					"owner":              "devex",
					"credential_kind":    "api_token",
					"credential_ref":     "github-actions:repo/payments/env/prod/token",
					"masked_fingerprint": "sha256:gha-token-ref",
					"scopes":             []string{"deploy:write"},
					"expires_at":         "2026-07-01T00:00:00Z",
					"evidence_refs":      []string{"github-actions:secret-scan/evt-7"},
				},
				{
					"surface":            "saas",
					"system":             "stripe",
					"external_id":        "restricted-key/payments",
					"principal":          "payments-api",
					"owner":              "payments",
					"credential_kind":    "api_key",
					"credential_ref":     "stripe:restricted-key/payments",
					"masked_fingerprint": "sha256:stripe-api-key-ref",
					"scopes":             []string{"charges:read"},
					"last_seen_at":       "2026-06-22T10:15:00Z",
					"evidence_refs":      []string{"stripe:audit/key-9"},
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":            "idp",
					"system":             "okta",
					"external_id":        "app/payments-refresh-token",
					"principal":          "payments-oauth-client",
					"owner":              "identity",
					"credential_kind":    "refresh_token",
					"credential_ref":     "okta:app/payments-refresh-token",
					"masked_fingerprint": "sha256:okta-refresh-token-ref",
					"scopes":             []string{"offline_access", "payments.read"},
					"last_seen_at":       "2026-06-19T09:00:00Z",
					"evidence_refs":      []string{"okta:system-log/evt-9"},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create API-key/token source: status %d body %s", status, body)
	}
	var source struct {
		ID       string          `json:"id"`
		TenantID string          `json:"tenant_id"`
		Kind     string          `json:"kind"`
		Config   json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode API-key/token source: %v (%s)", err, body)
	}
	if source.ID == "" || source.TenantID != h.tenant || source.Kind != "api_key" {
		t.Fatalf("bad API-key/token source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start API-key/token run: status %d body %s", status, body)
	}
	var queued struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		SourceID string `json:"source_id"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued API-key/token run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.SourceID != source.ID || queued.Status != "queued" {
		t.Fatalf("bad queued API-key/token run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain API-key/token outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get API-key/token run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed API-key/token run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 5 || completed.Discovered != 5 || completed.Failed != 0 {
		t.Fatalf("completed API-key/token run = %+v, want five successful observations", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list API-key/token findings: status %d body %s", status, body)
	}
	for _, forbidden := range []string{rawToken, "ghp_", "token_value", "access_token_value", "refresh_token_value"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("API-key/token findings leaked inline credential material %q: %s", forbidden, body)
		}
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode API-key/token findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 5 {
		t.Fatalf("API-key/token finding count = %d body %s, want 5", len(findings.Items), body)
	}
	seenKinds := map[string]bool{}
	for _, f := range findings.Items {
		if f.Ref == "" || f.Provenance == "" || !strings.HasPrefix(f.Provenance, "api_key:") || f.Fingerprint == "" {
			t.Fatalf("bad API-key/token finding identity: %+v", f)
		}
		if f.RiskScore < 50 {
			t.Fatalf("API-key/token finding risk score too low: %+v", f)
		}
		if f.Metadata["capability"] != "CAP-NHI-04" {
			t.Fatalf("API-key/token finding missing CAP-NHI-04 metadata: %+v", f.Metadata)
		}
		if f.Metadata["credential_ref"] == "" || f.Metadata["masked_fingerprint"] == "" {
			t.Fatalf("API-key/token finding missing safe reference metadata: %+v", f.Metadata)
		}
		seenKinds[f.Kind] = true
	}
	for _, want := range []string{"api_key", "api_token", "personal_access_token"} {
		if !seenKinds[want] {
			t.Fatalf("API-key/token discovery missing %s; seen=%+v body=%s", want, seenKinds, body)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/nhi/inventory", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list NHI inventory after API-key/token discovery: status %d body %s", status, body)
	}
	var inventory struct {
		Summary  map[string]int `json:"summary"`
		Coverage []string       `json:"coverage"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil {
		t.Fatalf("decode NHI inventory after API-key/token discovery: %v (%s)", err, body)
	}
	for _, want := range []string{"api_key", "token"} {
		if inventory.Summary[want] == 0 {
			t.Fatalf("unified NHI inventory missing %s after API-key/token discovery: %+v", want, inventory.Summary)
		}
	}
	if !containsString(inventory.Coverage, "personal_access_token") {
		t.Fatalf("unified NHI inventory coverage missing personal_access_token: %+v", inventory.Coverage)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; API-key/token discovery is not fully event-sourced", eventType)
		}
	}
}

// TestServedOwnershipAttributionCAPGOV01EndToEnd proves CAP-GOV-01 is served:
// the product can answer which human owner, team, or vendor is accountable for
// each managed or discovered NHI, and it calls out orphaned NHIs instead of
// treating advertised owner metadata as served governance.
func TestServedOwnershipAttributionCAPGOV01EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write", "identities:write",
		"discovery:read", "discovery:write", "nhi:read",
	)

	createOwner := func(kind, name, email string) string {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
			"kind":  kind,
			"name":  name,
			"email": email,
		})
		if status != http.StatusCreated {
			t.Fatalf("create %s owner: status %d body %s", kind, status, body)
		}
		var owner struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &owner); err != nil {
			t.Fatalf("decode %s owner: %v (%s)", kind, err, body)
		}
		if owner.ID == "" {
			t.Fatalf("create %s owner returned no id: %s", kind, body)
		}
		return owner.ID
	}
	humanOwnerID := createOwner("user", "Priya Human", "priya@example.test")
	teamOwnerID := createOwner("team", "Platform Team", "platform@example.test")
	vendorOwnerID := createOwner("vendor", "Acme SaaS", "support@acme.example")

	for _, in := range []map[string]any{
		{"kind": "x509_certificate", "name": "human-owned-x509", "owner_id": humanOwnerID},
		{"kind": "secret", "name": "team-owned-secret", "owner_id": teamOwnerID},
	} {
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, in)
		if status != http.StatusCreated {
			t.Fatalf("create attributed identity: status %d body %s", status, body)
		}
	}

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "cap-gov-01-token-attribution",
		"kind": "api_key",
		"config": map[string]any{
			"observations": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":            "saas",
					"system":             "acme",
					"external_id":        "apps/payments/token",
					"principal":          "payments-vendor-token",
					"owner":              "Acme SaaS",
					"display_name":       "vendor-owned-token",
					"credential_kind":    "api_key",
					"credential_ref":     "acme:apps/payments/token",
					"masked_fingerprint": "sha256:vendor-token-ref",
					"evidence_refs":      []string{"acme:audit/tokens/7"},
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"surface":            "ci",
					"system":             "github-actions",
					"external_id":        "repo/payments/orphan",
					"principal":          "orphaned-ci-token",
					"display_name":       "orphaned-ci-token",
					"credential_kind":    "personal_access_token",
					"credential_ref":     "github-actions:repo/payments/orphan",
					"masked_fingerprint": "sha256:orphaned-token-ref",
					"evidence_refs":      []string{"github:audit/orphaned-token"},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create attribution discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode attribution source: %v (%s)", err, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start attribution discovery run: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain attribution discovery run: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/ownership/attribution", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list ownership attribution: status %d body %s", status, body)
	}
	var out struct {
		Items []struct {
			Kind                string   `json:"kind"`
			DisplayName         string   `json:"display_name"`
			AttributionStatus   string   `json:"attribution_status"`
			AttributionSource   string   `json:"attribution_source"`
			AttributionEvidence []string `json:"attribution_evidence"`
			Owner               *struct {
				ID    string `json:"id"`
				Kind  string `json:"kind"`
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"owner"`
		} `json:"items"`
		Summary  map[string]int `json:"summary"`
		Coverage []string       `json:"coverage"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode ownership attribution: %v (%s)", err, body)
	}
	for _, coverage := range []string{"human_owner", "team_owner", "vendor_owner", "orphaned"} {
		if !containsString(out.Coverage, coverage) {
			t.Fatalf("ownership attribution coverage missing %s: %+v", coverage, out.Coverage)
		}
	}
	for key, wantMin := range map[string]int{"total": 4, "attributed": 3, "orphaned": 1, "user": 1, "team": 1, "vendor": 1} {
		if out.Summary[key] < wantMin {
			t.Fatalf("summary[%s] = %d, want at least %d: %+v body=%s", key, out.Summary[key], wantMin, out.Summary, body)
		}
	}
	byName := map[string]struct {
		Status string
		Source string
		Owner  *struct {
			ID    string `json:"id"`
			Kind  string `json:"kind"`
			Name  string `json:"name"`
			Email string `json:"email"`
		}
		Evidence []string
	}{}
	for _, item := range out.Items {
		byName[item.DisplayName] = struct {
			Status string
			Source string
			Owner  *struct {
				ID    string `json:"id"`
				Kind  string `json:"kind"`
				Name  string `json:"name"`
				Email string `json:"email"`
			}
			Evidence []string
		}{Status: item.AttributionStatus, Source: item.AttributionSource, Owner: item.Owner, Evidence: item.AttributionEvidence}
	}
	for name, want := range map[string]struct {
		id     string
		kind   string
		source string
	}{
		"human-owned-x509":   {id: humanOwnerID, kind: "user", source: "owner_id"},
		"team-owned-secret":  {id: teamOwnerID, kind: "team", source: "owner_id"},
		"vendor-owned-token": {id: vendorOwnerID, kind: "vendor", source: "metadata_owner"},
	} {
		got, ok := byName[name]
		if !ok {
			t.Fatalf("ownership attribution missing %q; names=%+v body=%s", name, byName, body)
		}
		if got.Status != "attributed" || got.Source != want.source || got.Owner == nil || got.Owner.ID != want.id || got.Owner.Kind != want.kind || len(got.Evidence) == 0 {
			t.Fatalf("bad attribution for %s: %+v want owner %s/%s via %s", name, got, want.id, want.kind, want.source)
		}
	}
	orphan, ok := byName["orphaned-ci-token"]
	if !ok {
		t.Fatalf("ownership attribution missing orphaned discovery token; names=%+v body=%s", byName, body)
	}
	if orphan.Status != "orphaned" || orphan.Owner != nil || orphan.Source != "unattributed" {
		t.Fatalf("bad orphan attribution: %+v", orphan)
	}
}

// TestServedServiceAccountDiscoveryCAPNHI03EndToEnd proves CAP-NHI-03 is served
// through a dedicated metadata-only source kind that covers both AD/on-prem and
// cloud service-account inventory, then projects the findings through the normal
// tenant-scoped discovery event path.
func TestServedServiceAccountDiscoveryCAPNHI03EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "service-account-inventory",
		"kind": "service_account",
		"config": map[string]any{
			"accounts": []map[string]any{
				{
					"surface":         "active_directory",
					"provider":        "ad",
					"directory":       "corp.example",
					"account_id":      "S-1-5-21-1000",
					"principal":       "svc-payments@corp.example",
					"display_name":    "Payments service account",
					"owner":           "identity",
					"enabled":         true,
					"groups":          []string{"CN=Payments,OU=Service Accounts,DC=corp,DC=example"},
					"credential_refs": []string{"ad:corp.example:svc-payments"},
				},
				{
					"surface":         "cloud",
					"provider":        "aws-iam",
					"directory":       "111111111111",
					"account_id":      "role/payments-prod",
					"principal":       "arn:aws:iam::111111111111:role/payments-prod",
					"display_name":    "payments-prod role",
					"owner":           "platform",
					"privileged":      true,
					"roles":           []string{"AdministratorAccess"},
					"credential_refs": []string{"aws:iam:role/payments-prod"},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create service-account source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "service_account" {
		t.Fatalf("bad service-account source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start service-account run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain service-account discovery outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get service-account run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 2 || completed.Discovered != 2 || completed.Failed != 0 {
		t.Fatalf("completed run = %+v, want two successful service-account observations", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list service-account findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode service-account findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 2 {
		t.Fatalf("findings count = %d body %s, want 2", len(findings.Items), body)
	}
	surfaces := map[string]bool{}
	for _, f := range findings.Items {
		if f.Kind != "service_account" || f.Ref == "" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "service_account:") {
			t.Fatalf("bad service-account finding: %+v", f)
		}
		if f.RiskScore <= 0 {
			t.Fatalf("service-account finding should carry risk score: %+v", f)
		}
		if got, _ := f.Metadata["capability"].(string); got != "CAP-NHI-03" {
			t.Fatalf("capability metadata = %q, want CAP-NHI-03", got)
		}
		surface, _ := f.Metadata["surface"].(string)
		surfaces[surface] = true
	}
	for _, surface := range []string{"ad", "cloud"} {
		if !surfaces[surface] {
			t.Fatalf("surface %q was not represented in findings: %+v", surface, surfaces)
		}
	}
	if strings.Contains(string(body), "raw-value") || strings.Contains(string(body), "password") {
		t.Fatalf("service-account discovery findings leaked inline credential material: %s", body)
	}
}

// TestServedOAuthGrantDiscoveryCAPOAUTH01EndToEnd is the COMPETE-002 proof:
// CAP-OAUTH-01 is served through the tenant-scoped discovery source/run/finding
// path for metadata-only OAuth app grants, SaaS-to-SaaS consent, and scopes.
func TestServedOAuthGrantDiscoveryCAPOAUTH01EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "oauth-grants",
		"kind": "oauth_grant",
		"config": map[string]any{
			"grants": []map[string]any{
				{
					"provider":     "okta",
					"app_id":       "0oa-payments",
					"app_name":     "Payments BI Export",
					"principal":    "payments-bi-export",
					"resource":     "google-workspace",
					"scopes":       []string{"drive.readonly", "admin.directory.user.readonly"},
					"consent_type": "admin",
					"third_party":  true,
					"owner":        "finance-platform",
				},
				{
					"provider":     "entra-id",
					"app_id":       "app-invoice-sync",
					"app_name":     "Invoice Sync",
					"principal":    "invoice-sync",
					"resource":     "salesforce",
					"scopes":       []string{"api.read", "contacts.write"},
					"consent_type": "user",
					"third_party":  true,
					"owner":        "revops",
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create OAuth grant source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode OAuth grant source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "oauth_grant" {
		t.Fatalf("bad OAuth grant source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start OAuth grant run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued OAuth grant run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued OAuth grant run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain OAuth grant discovery outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get OAuth grant run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed OAuth grant run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 2 || completed.Discovered != 2 || completed.Failed != 0 {
		t.Fatalf("completed OAuth grant run = %+v, want two discovered grants", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list OAuth grant findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "raw-value") || strings.Contains(string(body), "client_secret") {
		t.Fatalf("OAuth grant discovery findings leaked inline credential material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode OAuth grant findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 2 {
		t.Fatalf("OAuth grant finding count = %d body %s, want 2", len(findings.Items), body)
	}
	providers := map[string]bool{}
	for _, f := range findings.Items {
		if f.Kind != "oauth_grant" || f.Ref == "" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "oauth_grant:") {
			t.Fatalf("bad OAuth grant finding: %+v", f)
		}
		if f.RiskScore <= 0 {
			t.Fatalf("OAuth grant finding should carry risk score: %+v", f)
		}
		provider, _ := f.Metadata["provider"].(string)
		providers[provider] = true
		if f.Metadata["app_id"] == "" || f.Metadata["resource"] == "" {
			t.Fatalf("OAuth grant finding is missing app/resource metadata: %+v", f)
		}
		scopes, ok := f.Metadata["scopes"].([]any)
		if !ok || len(scopes) == 0 {
			t.Fatalf("OAuth grant finding is missing scope metadata: %+v", f)
		}
	}
	for _, provider := range []string{"okta", "entra-id"} {
		if !providers[provider] {
			t.Fatalf("provider %q was not represented in findings: %+v", provider, providers)
		}
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; OAuth grant discovery is not fully event-sourced", eventType)
		}
	}
}

// TestServedOAuthGrantAbuseDetectionCAPITDR03EndToEnd is the COMPETE-064
// proof: CAP-ITDR-03 is served through tenant-scoped discovery source/run/finding
// records for malicious or abused OAuth grants without storing OAuth secrets.
func TestServedOAuthGrantAbuseDetectionCAPITDR03EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "oauth-abuse",
		"kind": "oauth_grant",
		"config": map[string]any{
			"grants": []map[string]any{
				{
					"provider":           "entra-id",
					"app_id":             "evil-consent-app",
					"app_name":           "Mail Exporter",
					"principal":          "legacy-mail-archive",
					"resource":           "microsoft-graph",
					"scopes":             []string{"offline_access", "Directory.ReadWrite.All", "Mail.ReadWrite", "*.default"},
					"consent_type":       "admin",
					"third_party":        true,
					"publisher":          "Unverified Apps LLC",
					"publisher_verified": false,
					"tenant":             "external-tenant",
					"observed_at":        "2026-06-04T02:15:00Z",
					"redirect_uris":      []string{"http://evil.example/callback", "https://*.evil.example/callback"},
					"tags":               []string{"shadow-it"},
					"threat_signals":     []string{"consent_phishing", "admin_consent_from_unfamiliar_ip"},
					"evidence_refs":      []string{"entra:audit/consent-42", "itdr:case/oauth-7"},
					"source_event_ref":   "entra:audit/consent-42",
				},
				{
					"provider":     "okta",
					"app_id":       "0oa-invoice",
					"app_name":     "Invoice Sync",
					"principal":    "invoice-sync",
					"resource":     "salesforce",
					"scopes":       []string{"api.read"},
					"consent_type": "user",
					"third_party":  true,
					"owner":        "revops",
					"publisher":    "Trusted ISV",
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create OAuth abuse source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode OAuth abuse source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "oauth_grant" {
		t.Fatalf("bad OAuth abuse source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start OAuth abuse run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued OAuth abuse run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued OAuth abuse run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain OAuth abuse discovery outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get OAuth abuse run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed OAuth abuse run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 2 || completed.Discovered != 3 || completed.Failed != 0 {
		t.Fatalf("completed OAuth abuse run = %+v, want two inventory findings plus one abuse finding", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list OAuth abuse findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "client_secret") || strings.Contains(string(body), "access_token") || strings.Contains(string(body), "refresh_token") {
		t.Fatalf("OAuth abuse findings leaked inline credential material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode OAuth abuse findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 3 {
		t.Fatalf("OAuth abuse finding count = %d body %s, want 3", len(findings.Items), body)
	}
	var abuse *struct {
		Kind        string         `json:"kind"`
		Ref         string         `json:"ref"`
		Provenance  string         `json:"provenance"`
		Fingerprint string         `json:"fingerprint"`
		RiskScore   int            `json:"risk_score"`
		Metadata    map[string]any `json:"metadata"`
	}
	for i := range findings.Items {
		if findings.Items[i].Kind == "oauth_grant_abuse" {
			abuse = &findings.Items[i]
			break
		}
	}
	if abuse == nil {
		t.Fatalf("missing OAuth grant abuse finding: %+v", findings.Items)
	}
	if abuse.Ref != "legacy-mail-archive" || abuse.Fingerprint == "" || !strings.HasPrefix(abuse.Provenance, "oauth_grant_abuse:entra-id:evil-consent-app:microsoft-graph:") {
		t.Fatalf("bad OAuth grant abuse identity: %+v", abuse)
	}
	if abuse.RiskScore < 90 {
		t.Fatalf("OAuth grant abuse risk score = %d, want high-confidence abused grant", abuse.RiskScore)
	}
	if abuse.Metadata["capability"] != "CAP-ITDR-03" || abuse.Metadata["app_id"] != "evil-consent-app" {
		t.Fatalf("OAuth grant abuse missing CAP-ITDR-03 metadata: %+v", abuse.Metadata)
	}
	reasons, ok := abuse.Metadata["abuse_reasons"].([]any)
	if !ok {
		t.Fatalf("OAuth grant abuse finding is missing reasons: %+v", abuse.Metadata)
	}
	seen := map[string]bool{}
	for _, reason := range reasons {
		if s, ok := reason.(string); ok {
			seen[s] = true
		}
	}
	for _, reason := range []string{"provider_threat_signal", "dangerous_wildcard_scope", "offline_access_high_privilege", "unverified_publisher_high_privilege", "suspicious_redirect_uri"} {
		if !seen[reason] {
			t.Fatalf("reason %q missing from OAuth grant abuse finding: %+v", reason, seen)
		}
	}
	refs, ok := abuse.Metadata["evidence_refs"].([]any)
	if !ok || len(refs) != 2 {
		t.Fatalf("OAuth grant abuse finding is missing evidence refs: %+v", abuse.Metadata)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; OAuth grant abuse detection is not fully event-sourced", eventType)
		}
	}
}

// TestServedNHIBehaviorAnomalyCAPITDR01EndToEnd is the COMPETE-003 proof:
// CAP-ITDR-01 is served through tenant-scoped discovery source/run/finding
// records for NHI behavior baselines and anomaly detection across IP, geo,
// user-agent, usage-spike, and off-hours dimensions.
func TestServedNHIBehaviorAnomalyCAPITDR01EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "nhi-behavior",
		"kind": "nhi_behavior",
		"config": map[string]any{
			"business_hours": map[string]any{"start_hour": 8, "end_hour": 18},
			"events": []map[string]any{
				{
					"principal":   "payments-api",
					"occurred_at": "2026-06-01T10:00:00Z",
					"ip":          "198.51.100.10",
					"geo":         "US",
					"user_agent":  "payments-agent/1.0",
					"action":      "token_use",
					"usage_count": 10,
					"baseline":    true,
				},
				{
					"principal":   "payments-api",
					"occurred_at": "2026-06-02T02:15:00Z",
					"ip":          "203.0.113.9",
					"geo":         "DE",
					"user_agent":  "curl/8.7",
					"action":      "token_use",
					"usage_count": 90,
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create NHI behavior source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode NHI behavior source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "nhi_behavior" {
		t.Fatalf("bad NHI behavior source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start NHI behavior run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued NHI behavior run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued NHI behavior run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain NHI behavior outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get NHI behavior run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed NHI behavior run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 1 || completed.Failed != 0 {
		t.Fatalf("completed NHI behavior run = %+v, want one anomaly finding", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list NHI behavior findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "raw-value") || strings.Contains(string(body), "token\":\"") {
		t.Fatalf("NHI behavior findings leaked inline credential material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode NHI behavior findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("NHI behavior finding count = %d body %s, want 1", len(findings.Items), body)
	}
	f := findings.Items[0]
	if f.Kind != "nhi_behavior_anomaly" || f.Ref != "payments-api" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "nhi_behavior:payments-api:") {
		t.Fatalf("bad NHI behavior finding: %+v", f)
	}
	if f.RiskScore < 90 {
		t.Fatalf("NHI behavior finding risk score = %d, want high confidence anomaly", f.RiskScore)
	}
	reasons, ok := f.Metadata["anomaly_reasons"].([]any)
	if !ok {
		t.Fatalf("NHI behavior finding is missing anomaly reasons: %+v", f)
	}
	seen := map[string]bool{}
	for _, reason := range reasons {
		if s, ok := reason.(string); ok {
			seen[s] = true
		}
	}
	for _, reason := range []string{"unfamiliar_ip", "unfamiliar_geo", "unfamiliar_user_agent", "usage_spike", "off_hours"} {
		if !seen[reason] {
			t.Fatalf("reason %q missing from NHI behavior anomaly: %+v", reason, seen)
		}
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; NHI behavior discovery is not fully event-sourced", eventType)
		}
	}
}

// TestServedCompromisedCredentialDetectionCAPITDR02EndToEnd is the COMPETE-008
// proof: CAP-ITDR-02 is served through tenant-scoped discovery source/run/finding
// records for stolen-token and compromised-credential evidence, with only
// credential references and external evidence refs stored in the control plane.
func TestServedCompromisedCredentialDetectionCAPITDR02EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "compromised-credentials",
		"kind": "credential_compromise",
		"config": map[string]any{
			"signals": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"principal":       "payments-api",
					"credential_ref":  "api-token:payments-ci",
					"credential_kind": "api_token",
					"provider":        "github-actions",
					"detector":        "honeytoken",
					"observed_at":     "2026-06-03T03:15:00Z",
					"reason":          "revoked token replayed from unfamiliar network",
					"confidence":      "critical",
					"evidence_refs": []string{
						"audit:api-token-use/evt-42",
						"threatintel:leak/sha256",
					},
					"source_event_ref": "github-audit:evt-42",
					"ip":               "203.0.113.44",
					"geo":              "DE",
					"user_agent":       "curl/8.7",
					"action":           "token_use",
					"owner":            "platform",
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create compromised-credential source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode compromised-credential source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "credential_compromise" {
		t.Fatalf("bad compromised-credential source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start compromised-credential run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued compromised-credential run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued compromised-credential run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain compromised-credential outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get compromised-credential run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed compromised-credential run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 1 || completed.Failed != 0 {
		t.Fatalf("completed compromised-credential run = %+v, want one finding", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list compromised-credential findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "raw-token-value") || strings.Contains(string(body), "access_token") || strings.Contains(string(body), "token\":\"") {
		t.Fatalf("compromised-credential findings leaked inline credential material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			RiskScore   int            `json:"risk_score"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode compromised-credential findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("compromised-credential finding count = %d body %s, want 1", len(findings.Items), body)
	}
	f := findings.Items[0]
	if f.Kind != "compromised_credential" || f.Ref != "api-token:payments-ci" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "credential_compromise:github-actions:honeytoken:") {
		t.Fatalf("bad compromised-credential finding: %+v", f)
	}
	if f.RiskScore < 95 {
		t.Fatalf("compromised-credential finding risk score = %d, want critical stolen-token signal", f.RiskScore)
	}
	if f.Metadata["owasp_category"] != "NHI2" || f.Metadata["capability"] != "CAP-ITDR-02" {
		t.Fatalf("compromised-credential finding missing CAP-ITDR-02 metadata: %+v", f.Metadata)
	}
	refs, ok := f.Metadata["evidence_refs"].([]any)
	if !ok || len(refs) != 2 {
		t.Fatalf("compromised-credential finding is missing evidence refs: %+v", f)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; compromised-credential discovery is not fully event-sourced", eventType)
		}
	}
}

// TestServedKubernetesIngressGatewayAutoIssuanceCAPK8S03EndToEnd is the
// COMPETE-001 proof: CAP-K8S-03 is served through tenant-scoped discovery
// source/run/finding records and mints signer-backed public certificate inventory
// rows for Kubernetes Ingress and Gateway API TLS resources.
func TestServedKubernetesIngressGatewayAutoIssuanceCAPK8S03EndToEnd(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "k8s-ingress-gateway",
		"kind": "k8s_ingress_gateway",
		"config": map[string]any{
			"resources": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"kind":            "Ingress",
					"api_version":     "networking.k8s.io/v1",
					"namespace":       "payments",
					"name":            "payments-web",
					"tls_secret_name": "payments-web-tls",
					"hosts":           []string{"payments.example.com"},
					"auto_issue":      true,
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"kind":            "Gateway",
					"api_version":     "gateway.networking.k8s.io/v1",
					"namespace":       "edge",
					"name":            "public",
					"tls_secret_name": "edge-public-tls",
					"hosts":           []string{"edge.example.com", "api.example.com"},
					"auto_issue":      true,
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create Kubernetes ingress/gateway source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode Kubernetes source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "k8s_ingress_gateway" {
		t.Fatalf("bad Kubernetes source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start Kubernetes ingress/gateway run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued Kubernetes run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued Kubernetes run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain Kubernetes ingress/gateway outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get Kubernetes ingress/gateway run: status %d body %s", status, body)
	}
	var completed struct {
		Status        string `json:"status"`
		Targets       int    `json:"targets"`
		Discovered    int    `json:"discovered"`
		Failed        int    `json:"failed"`
		Error         string `json:"error"`
		TargetResults []struct {
			Target string `json:"target"`
			Status string `json:"status"`
		} `json:"target_results"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed Kubernetes run: %v (%s)", err, body)
	}
	// Owner decision 2026-10-25 (B15-L1): delivery belongs to the in-cluster
	// agent, which is not built yet, so both discovered resources are reported
	// not delivered with the reason and nothing is issued.
	if completed.Status != "partial" || completed.Targets != 2 || completed.Discovered != 2 || completed.Failed != 0 ||
		!strings.Contains(completed.Error, "not delivered") || len(completed.TargetResults) != 2 {
		t.Fatalf("completed Kubernetes run = %+v, want two discovered resources reported not delivered", completed)
	}
	for _, result := range completed.TargetResults {
		if result.Status != "not_delivered" {
			t.Fatalf("Kubernetes target outcome = %+v, want not_delivered", result)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list Kubernetes findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "raw-value") || strings.Contains(string(body), "private_key") {
		t.Fatalf("Kubernetes ingress/gateway findings leaked credential material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string         `json:"kind"`
			Ref         string         `json:"ref"`
			Provenance  string         `json:"provenance"`
			Fingerprint string         `json:"fingerprint"`
			Metadata    map[string]any `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode Kubernetes findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 2 {
		t.Fatalf("Kubernetes finding count = %d body %s, want 2", len(findings.Items), body)
	}
	seenResources := map[string]bool{}
	for _, f := range findings.Items {
		if f.Kind != "k8s_tls_auto_issuance" || f.Ref == "" || f.Fingerprint == "" || !strings.HasPrefix(f.Provenance, "k8s_ingress_gateway:") {
			t.Fatalf("bad Kubernetes auto-issuance finding: %+v", f)
		}
		resourceKind, _ := f.Metadata["resource_kind"].(string)
		namespace, _ := f.Metadata["namespace"].(string)
		name, _ := f.Metadata["name"].(string)
		seenResources[resourceKind+":"+namespace+"/"+name] = true
		hosts, ok := f.Metadata["hosts"].([]any)
		if !ok || len(hosts) == 0 {
			t.Fatalf("Kubernetes finding is missing host metadata: %+v", f)
		}
		if f.Metadata["tls_secret_name"] == "" {
			t.Fatalf("Kubernetes finding is missing TLS Secret metadata: %+v", f)
		}
	}
	for _, resource := range []string{"Ingress:payments/payments-web", "Gateway:edge/public"} {
		if !seenResources[resource] {
			t.Fatalf("resource %q was not represented in findings: %+v", resource, seenResources)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/certificates", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list certificates after the Kubernetes run: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "discovery:k8s_ingress_gateway") {
		t.Fatalf("the Kubernetes run recorded a certificate nobody delivered: %s", body)
	}

	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; the Kubernetes run is not fully event-sourced", eventType)
		}
	}
}

// TestServedCloudCertificateDiscoveryACMEndToEnd is the DISC-04 acceptance proof:
// the served discovery dispatcher constructs the AWS ACM cloud-cert collector from a
// credential-reference-only source config, runs it from the outbox worker, records
// metadata-only discovery findings, and feeds the certificate inventory. The ACM
// backend here is an ACM-compatible HTTP double with read-only List/Get operations;
// real cloud credentials can point the same config at AWS ACM.
func TestServedCloudCertificateDiscoveryACMEndToEnd(t *testing.T) {
	arn := "arn:aws:acm:us-east-1:111111111111:certificate/cloud-edge"
	var seen []string
	acm := servedACMDouble(map[string]string{
		arn: servedCloudCertPEM(t, "cloud-edge.example", "cloud-edge.example"),
	}, &seen)
	t.Cleanup(acm.Close)
	t.Setenv("TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID", "AKID")
	t.Setenv("TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY", "SECRET")

	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("cloud_certificate", []string{acm.URL},
		"env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID",
		"env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY",
	))
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read", string(authz.PrivateEgress))

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "aws-acm-east",
		"kind": "cloud_certificate",
		"config": map[string]any{
			"providers": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"provider":               "aws-acm",
					"region":                 "us-east-1",
					"endpoint":               acm.URL,
					"allow_private_endpoint": true,
					"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, acm.URL)},
					"access_key_id_ref":      "env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID",
					"secret_access_key_ref":  "env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY",
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create cloud discovery source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "cloud_certificate" {
		t.Fatalf("bad cloud source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start cloud discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued run: %+v", queued)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain cloud discovery outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get cloud discovery run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed cloud run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 1 || completed.Failed != 0 {
		t.Fatalf("completed cloud run = %+v, want one successful cloud discovery", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list cloud findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "SECRET") || strings.Contains(string(body), "AKID") {
		t.Fatalf("served cloud finding leaked credential material or identifiers: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string          `json:"kind"`
			Ref         string          `json:"ref"`
			Provenance  string          `json:"provenance"`
			Fingerprint string          `json:"fingerprint"`
			Metadata    json.RawMessage `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode cloud findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("cloud findings count = %d body %s, want 1", len(findings.Items), body)
	}
	f := findings.Items[0]
	if f.Kind != "x509_certificate" || f.Ref != arn || f.Provenance != "cloud:aws-acm:"+arn || f.Fingerprint == "" {
		t.Fatalf("bad cloud finding: %+v", f)
	}
	var meta map[string]any
	if err := json.Unmarshal(f.Metadata, &meta); err != nil {
		t.Fatalf("decode cloud metadata: %v (%s)", err, f.Metadata)
	}
	if meta["provider"] != "aws-acm" || meta["location"] != "us-east-1" || meta["resource_id"] != arn {
		t.Fatalf("cloud finding metadata = %+v, want provider/location/resource id", meta)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/certificates", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list certificates after cloud discovery: status %d body %s", status, body)
	}
	var certs struct {
		Items []struct {
			DeploymentLocation string `json:"deployment_location"`
			Source             string `json:"source"`
			Fingerprint        string `json:"fingerprint"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &certs); err != nil {
		t.Fatalf("decode certificates: %v (%s)", err, body)
	}
	if len(certs.Items) != 1 || certs.Items[0].DeploymentLocation != arn || certs.Items[0].Source != "discovery:cloud:aws-acm" || certs.Items[0].Fingerprint == "" {
		t.Fatalf("inventory was not populated from cloud discovery: %+v", certs.Items)
	}

	for _, target := range seen {
		if target != "CertificateManager.ListCertificates" && target != "CertificateManager.GetCertificate" {
			t.Fatalf("cloud discovery invoked non-read-only ACM operation %q; seen=%v", target, seen)
		}
	}
	if len(seen) == 0 {
		t.Fatal("cloud discovery did not call the ACM backend")
	}
	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "certificate.recorded"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; cloud discovery is not event-sourced", eventType)
		}
	}
}

// TestServedCloudSecretDiscoveryAWSSecretsManagerEndToEnd is the C7-2 acceptance
// proof: a cloud_secret source uses credential references only, runs through the
// discovery outbox worker, reads AWS Secrets Manager through List/Get only, records
// metadata-only findings, and lands in the C7-1 triage lifecycle as unmanaged.
func TestServedCloudSecretDiscoveryAWSSecretsManagerEndToEnd(t *testing.T) {
	certSecret := "tls/web"
	plainSecret := "app/db"
	var seen []string
	sm := servedAWSSecretsManagerDouble(map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		certSecret:  servedCloudCertPEM(t, "sm-web.example", "sm-web.example"),
		plainSecret: "not a certificate",
	}, map[string]map[string]string{
		certSecret:  {"type": "certificate"},
		plainSecret: {"type": "certificate"},
	}, &seen)
	t.Cleanup(sm.Close)
	t.Setenv("TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID", "AKID")
	t.Setenv("TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY", "SECRET")

	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("cloud_secret", []string{sm.URL},
		"env:TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID",
		"env:TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY",
	))
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "aws-sm-east",
		"kind": "cloud_secret",
		"config": map[string]any{
			"providers": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"provider":               "aws-secrets-manager",
					"region":                 "us-east-1",
					"endpoint":               sm.URL,
					"allow_private_endpoint": true,
					"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, sm.URL)},
					"access_key_id_ref":      "env:TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID",
					"secret_access_key_ref":  "env:TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY",
					"tag_key":                "type",
					"tag_value":              "certificate",
					"inspect_content":        true,
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create cloud-secret source: status %d body %s", status, body)
	}
	var source struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	if source.ID == "" || source.Kind != "cloud_secret" {
		t.Fatalf("bad cloud-secret source response: %+v", source)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start cloud-secret discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if queued.ID == "" || queued.Status != "queued" {
		t.Fatalf("bad queued run: %+v", queued)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain cloud-secret outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get cloud-secret discovery run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed cloud-secret run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 1 || completed.Discovered != 3 || completed.Failed != 0 {
		t.Fatalf("completed cloud-secret run = %+v, want two metadata records plus one explicit content classification", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list cloud-secret findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "SECRET") || strings.Contains(string(body), "not a certificate") {
		t.Fatalf("served cloud-secret finding leaked secret material: %s", body)
	}
	var findings struct {
		Items []struct {
			Kind         string          `json:"kind"`
			Ref          string          `json:"ref"`
			Provenance   string          `json:"provenance"`
			Fingerprint  string          `json:"fingerprint"`
			TriageStatus string          `json:"triage_status"`
			Metadata     json.RawMessage `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode cloud-secret findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 3 {
		t.Fatalf("cloud-secret findings count = %d body %s, want 3", len(findings.Items), body)
	}
	f := findings.Items[0]
	for _, item := range findings.Items {
		if item.Kind == "x509_certificate" {
			f = item
		}
	}
	wantRef := "arn:aws:secretsmanager:us-east-1:111111111111:secret:" + certSecret
	if f.Kind != "x509_certificate" || f.Ref != wantRef || f.Provenance != "aws-sm://us-east-1/"+certSecret || f.Fingerprint == "" || f.TriageStatus != "unmanaged" {
		t.Fatalf("bad cloud-secret finding: %+v", f)
	}
	var meta map[string]any
	if err := json.Unmarshal(f.Metadata, &meta); err != nil {
		t.Fatalf("decode cloud-secret metadata: %v (%s)", err, f.Metadata)
	}
	if meta["provider"] != "aws-secrets-manager" || meta["secret_name"] != certSecret || meta["resource_id"] != wantRef {
		t.Fatalf("cloud-secret metadata = %+v, want provider/secret/resource", meta)
	}
	for _, target := range seen {
		if target != "secretsmanager.ListSecrets" && target != "secretsmanager.GetSecretValue" {
			t.Fatalf("cloud-secret discovery invoked non-read-only operation %q; seen=%v", target, seen)
		}
	}
	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; cloud-secret discovery is not event-sourced", eventType)
		}
	}
}

// TestServedCloudSecretDiscoveryAWSGCPVaultEndToEnd is the CAP-DISC-05 proof:
// one tenant-scoped cloud_secret source covers AWS Secrets Manager, GCP Secret
// Manager, and HashiCorp Vault KV without recording secret values.
func TestServedCloudSecretDiscoveryAWSGCPVaultEndToEnd(t *testing.T) {
	awsCert := "tls/aws-web"
	gcpCert := "gcp-web"
	vaultCert := "tls/vault-web"
	var awsSeen, gcpSeen, vaultSeen []string
	awsSM := servedAWSSecretsManagerDouble(map[string]string{
		awsCert:    servedCloudCertPEM(t, "aws-sm.example", "aws-sm.example"),
		"app/db":   "not a certificate",
		"tls/skip": servedCloudCertPEM(t, "aws-skip.example", "aws-skip.example"),
	}, map[string]map[string]string{
		awsCert:    {"type": "certificate"},
		"app/db":   {"type": "certificate"},
		"tls/skip": {"type": "opaque"},
	}, &awsSeen)
	t.Cleanup(awsSM.Close)
	gcpSM := servedGCPSecretManagerDouble(map[string]string{
		gcpCert:    servedCloudCertPEM(t, "gcp-sm.example", "gcp-sm.example"),
		"gcp-db":   "not a certificate",
		"gcp-skip": servedCloudCertPEM(t, "gcp-skip.example", "gcp-skip.example"),
	}, map[string]map[string]string{
		gcpCert:    {"type": "certificate"},
		"gcp-db":   {"type": "certificate"},
		"gcp-skip": {"type": "opaque"},
	}, &gcpSeen)
	t.Cleanup(gcpSM.Close)
	vault := servedVaultKVDouble(map[string]string{
		vaultCert:  servedCloudCertPEM(t, "vault-sm.example", "vault-sm.example"),
		"tls/db":   "not a certificate",
		"tls/skip": servedCloudCertPEM(t, "vault-skip.example", "vault-skip.example"),
	}, map[string]map[string]string{
		vaultCert:  {"type": "certificate"},
		"tls/db":   {"type": "certificate"},
		"tls/skip": {"type": "opaque"},
	}, &vaultSeen)
	t.Cleanup(vault.Close)
	t.Setenv("TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID", "AKID")
	t.Setenv("TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY", "SECRET")
	t.Setenv("TRSTCTL_DISCOVERY_GCP_SM_TOKEN", "gcp-token")
	t.Setenv("TRSTCTL_DISCOVERY_VAULT_TOKEN", "vault-token")

	h := newOperatingServedHarness(t, config.Protocols{},
		bindOutboundEnvCredentialRefs("cloud_secret", []string{awsSM.URL},
			"env:TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID",
			"env:TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY"),
		bindOutboundEnvCredentialRefs("cloud_secret", []string{gcpSM.URL}, "env:TRSTCTL_DISCOVERY_GCP_SM_TOKEN"),
		bindOutboundEnvCredentialRefs("cloud_secret", []string{vault.URL}, "env:TRSTCTL_DISCOVERY_VAULT_TOKEN"),
	)
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name": "aws-gcp-vault-secret-managers",
		"kind": "cloud_secret",
		"config": map[string]any{
			"providers": []map[string]any{
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"provider":               "aws-secrets-manager",
					"region":                 "us-east-1",
					"endpoint":               awsSM.URL,
					"allow_private_endpoint": true,
					"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, awsSM.URL)},
					"access_key_id_ref":      "env:TRSTCTL_DISCOVERY_AWS_SM_ACCESS_KEY_ID",
					"secret_access_key_ref":  "env:TRSTCTL_DISCOVERY_AWS_SM_SECRET_ACCESS_KEY",
					"tag_key":                "type",
					"tag_value":              "certificate",
					"inspect_content":        true,
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"provider":               "gcp-secret-manager",
					"project":                "p",
					"endpoint":               gcpSM.URL,
					"allow_private_endpoint": true,
					"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, gcpSM.URL)},
					"token_ref":              "env:TRSTCTL_DISCOVERY_GCP_SM_TOKEN",
					"label_key":              "type",
					"label_value":            "certificate",
					"inspect_content":        true,
				},
				{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
					"provider":               "hashicorp-vault",
					"vault_url":              vault.URL,
					"allow_private_endpoint": true,
					"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, vault.URL)},
					"token_ref":              "env:TRSTCTL_DISCOVERY_VAULT_TOKEN",
					"mount":                  "secret",
					"path_prefix":            "tls",
					"tag_key":                "type",
					"tag_value":              "certificate",
					"inspect_content":        true,
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create multi-provider cloud-secret source: status %d body %s", status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated {
		t.Fatalf("start multi-provider cloud-secret discovery run: status %d body %s", status, body)
	}
	var queued struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &queued); err != nil {
		t.Fatalf("decode queued run: %v (%s)", err, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain multi-provider cloud-secret outbox: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get multi-provider cloud-secret discovery run: status %d body %s", status, body)
	}
	var completed struct {
		Status     string `json:"status"`
		Targets    int    `json:"targets"`
		Discovered int    `json:"discovered"`
		Failed     int    `json:"failed"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed run: %v (%s)", err, body)
	}
	if completed.Status != "succeeded" || completed.Targets != 3 || completed.Discovered != 9 || completed.Failed != 0 {
		t.Fatalf("completed multi-provider run = %+v, want six metadata records plus three explicit classifications", completed)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list multi-provider cloud-secret findings: status %d body %s", status, body)
	}
	for _, leak := range []string{"SECRET", "gcp-token", "vault-token", "not a certificate"} {
		if strings.Contains(string(body), leak) {
			t.Fatalf("served multi-provider cloud-secret finding leaked %q: %s", leak, body)
		}
	}
	var findings struct {
		Items []struct {
			Kind        string          `json:"kind"`
			Fingerprint string          `json:"fingerprint"`
			Metadata    json.RawMessage `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 9 {
		t.Fatalf("cloud-secret findings count = %d body %s, want 9", len(findings.Items), body)
	}
	seenProviders := map[string]bool{}
	certificateFindings := 0
	for _, f := range findings.Items {
		if (f.Kind != "x509_certificate" && f.Kind != "cloud_secret_resource") || f.Fingerprint == "" {
			t.Fatalf("bad cloud-secret finding: %+v", f)
		}
		if f.Kind == "x509_certificate" {
			certificateFindings++
		}
		var meta map[string]any
		if err := json.Unmarshal(f.Metadata, &meta); err != nil {
			t.Fatalf("decode metadata: %v (%s)", err, f.Metadata)
		}
		provider, _ := meta["provider"].(string)
		seenProviders[provider] = true
	}
	if certificateFindings != 3 {
		t.Fatalf("explicit content-classification findings = %d, want 3", certificateFindings)
	}
	for _, provider := range []string{"aws-secrets-manager", "gcp-secret-manager", "hashicorp-vault"} {
		if !seenProviders[provider] {
			t.Fatalf("missing provider %s in findings metadata: %+v", provider, seenProviders)
		}
	}
	for _, target := range awsSeen {
		if target != "secretsmanager.ListSecrets" && target != "secretsmanager.GetSecretValue" {
			t.Fatalf("AWS SM discovery invoked non-read-only operation %q; seen=%v", target, awsSeen)
		}
	}
	for _, method := range gcpSeen {
		if method != http.MethodGet {
			t.Fatalf("GCP SM discovery issued %s; it must stay GET-only", method)
		}
	}
	for _, op := range vaultSeen {
		if !strings.HasPrefix(op, "LIST ") && !strings.HasPrefix(op, "GET ") {
			t.Fatalf("Vault KV discovery invoked non-read-only operation %q; seen=%v", op, vaultSeen)
		}
	}
	for _, eventType := range []string{"discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; multi-provider cloud-secret discovery is not event-sourced", eventType)
		}
	}
}

func servedACMDouble(arnToPEM map[string]string, seen *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		*seen = append(*seen, target)
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch target {
		case "CertificateManager.ListCertificates":
			var summaries []map[string]string
			for arn := range arnToPEM {
				summaries = append(summaries, map[string]string{"CertificateArn": arn})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"CertificateSummaryList": summaries})
		case "CertificateManager.GetCertificate":
			var req struct{ CertificateArn string }
			_ = json.Unmarshal(body, &req)
			_ = json.NewEncoder(w).Encode(map[string]any{"Certificate": arnToPEM[req.CertificateArn]})
		default:
			http.Error(w, "unexpected target "+target, http.StatusBadRequest)
		}
	}))
}

func servedAWSSecretsManagerDouble(secrets map[string]string, tags map[string]map[string]string, seen *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		*seen = append(*seen, target)
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch target {
		case "secretsmanager.ListSecrets":
			var list []map[string]any
			for name := range secrets {
				var tagList []map[string]string
				for k, v := range tags[name] {
					tagList = append(tagList, map[string]string{"Key": k, "Value": v})
				}
				list = append(list, map[string]any{
					"Name": name,
					"ARN":  "arn:aws:secretsmanager:us-east-1:111111111111:secret:" + name,
					"Tags": tagList,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"SecretList": list})
		case "secretsmanager.GetSecretValue":
			var req struct {
				SecretID string `json:"SecretId"`
			}
			_ = json.Unmarshal(body, &req)
			_ = json.NewEncoder(w).Encode(map[string]any{"SecretString": secrets[req.SecretID]})
		default:
			http.Error(w, "unexpected target "+target, http.StatusBadRequest)
		}
	}))
}

func servedGCPSecretManagerDouble(secrets map[string]string, labels map[string]map[string]string, seen *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.Method)
		if r.Header.Get("Authorization") != "Bearer gcp-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/secrets") {
			var list []map[string]any
			for name := range secrets {
				list = append(list, map[string]any{
					"name":   "projects/p/secrets/" + name,
					"labels": labels[name],
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"secrets": list})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/versions/latest:access") {
			parts := strings.Split(r.URL.Path, "/")
			secretName := parts[len(parts)-3]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(secrets[secretName]))},
			})
			return
		}
		http.NotFound(w, r)
	}))
}

func servedVaultKVDouble(secrets map[string]string, customMetadata map[string]map[string]string, seen *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-Vault-Token") != "vault-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "LIST" && r.URL.Path == "/v1/secret/metadata/tls":
			var keys []string
			for name := range secrets {
				keys = append(keys, strings.TrimPrefix(name, "tls/"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/"):
			name := strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata/")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"current_version": 1, "oldest_version": 1, "updated_time": "2026-08-25T00:00:00Z",
				"custom_metadata": customMetadata[name],
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/secret/data/"):
			name := strings.TrimPrefix(r.URL.Path, "/v1/secret/data/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]string{
						"tls.crt": secrets[name],
					},
					"metadata": map[string]any{
						"custom_metadata": customMetadata[name],
					},
				},
			})
		default:
			http.Error(w, "unexpected Vault operation", http.StatusBadRequest)
		}
	}))
}

func servedCloudCertPEM(t *testing.T, commonName string, dns ...string) string {
	t.Helper()
	hosts := append([]string{commonName}, dns...)
	cert, err := mtls.SelfSignedServerCert(hosts, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return string(cert.TrustPEM)
}

func servedHealthLeafPEM(t *testing.T, h *servedHarness, cn string, ttl time.Duration) string {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate health leaf key: %v", err)
	}
	t.Cleanup(key.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: cn,
		DNSNames:   []string{cn},
	}, key)
	if err != nil {
		t.Fatalf("create health leaf CSR: %v", err)
	}
	certPEM, err := h.srv.IssueLeaf(t.Context(), csrDER, ttl)
	if err != nil {
		t.Fatalf("issue health leaf: %v", err)
	}
	return string(certPEM)
}

func ingestServedHealthCertificate(t *testing.T, h *servedHarness, tok, idemKey, certPEM, source, location string) {
	t.Helper()
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates", tok, idemKey, map[string]any{
		"pem":                 certPEM,
		"source":              source,
		"deployment_location": location,
	})
	if status != http.StatusCreated {
		t.Fatalf("ingest health certificate %q: status %d body %s", source, status, body)
	}
}

// A declared segment can be read back; before, only the audit log showed it.
func TestServedDiscoverySegmentsCanBeListed(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	for _, name := range []string{"office", "datacenter"} {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/discovery/segments", tok,
			"segment-list-"+name, map[string]any{"name": name, "ranges": []string{name + ".example.test"}, "staleness_hours": 24})
		if status != http.StatusCreated {
			t.Fatalf("declare %s: %d %s", name, status, body)
		}
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/segments", tok, nil)
	var listed struct {
		Items []struct {
			Name   string   `json:"name"`
			Ranges []string `json:"ranges"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &listed) != nil || len(listed.Items) != 2 {
		t.Fatalf("list segments = %d %s; want the two declared segments", status, body)
	}
	for _, item := range listed.Items {
		if len(item.Ranges) != 1 || item.Ranges[0] != item.Name+".example.test" {
			t.Fatalf("segment %s lists ranges %v", item.Name, item.Ranges)
		}
	}
}
