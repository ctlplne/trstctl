// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/drift"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/ctlog/ctlogtest"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/webhook"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestServedCTMonitoringAndDriftWorkers(t *testing.T) {
	secret := []byte("served-ct-drift-webhook-test-secret")
	sink := newServedWebhookSink(t, secret)
	driftRoot, tenantDriftRoot := tenantDriftFixture(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.DriftRoots = []string{driftRoot}
		d.NotificationChannels = []notify.Notifier{
			webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	shadowDER, shadowTBS, err := ctlogtest.IssueCert("shadow", "shadow.example.com")
	if err != nil {
		t.Fatal(err)
	}
	logSrv := ctlogtest.NewServer(ctlogtest.PrecertEntry(shadowDER, shadowTBS))
	t.Cleanup(logSrv.Close)

	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "Shadow site team", "shadow-owners@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.EnsureIdentity(t.Context(), h.tenant, "5ad00000-0000-4000-8000-000000000001", store.Identity{
		Kind: store.KindX509Certificate, Name: "shadow.example.com", OwnerID: owner.ID,
	}); err != nil {
		t.Fatal(err)
	}

	ctRunID := createAndRunDiscoverySource(t, h, tok, "ct-log-fixture", "ct_log", map[string]any{
		"logs":                   []string{logSrv.URL()},
		"watched_domains":        []string{"example.com"},
		"allow_private_endpoint": true,
		"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, logSrv.URL())},
	})
	// A source saved with the other discovery sources is polled without a second step too.
	if schedule, err := h.store.GetDiscoveryScheduleByName(t.Context(), h.tenant, "ct-log-fixture polling"); err != nil ||
		schedule.IntervalSeconds != 300 || !schedule.Enabled {
		t.Fatalf("CT source has no schedule of its own: %+v %v", schedule, err)
	}
	ctFindings := discoveryFindingsForRun(t, h, tok, ctRunID)
	if len(ctFindings.Items) != 1 {
		t.Fatalf("CT findings count = %d (%s), want 1", len(ctFindings.Items), ctFindings.Raw)
	}
	if f := ctFindings.Items[0]; f.Kind != "ct_unexpected_issuance" || f.Fingerprint == "" || !strings.Contains(f.Provenance, "ct:") {
		t.Fatalf("bad CT finding: %+v", f)
	}
	alert := sink.LastAlert()
	if sink.Accepted() != 1 || alert.Kind != notify.KindUnexpectedIssuance || alert.Subject != "CN=shadow" || alert.Severity != notify.AlertSeverityCritical {
		t.Fatalf("CT alert not dispatched through notification webhook: accepted=%d alert=%+v", sink.Accepted(), alert)
	}

	// The alert goes to the owner of the name and says what to do; the finding
	// names the certificate.
	if alert.OwnerName != "Shadow site team" || alert.Serial == "" || !strings.Contains(alert.Detail, ctmonitor.UnexpectedNextStep) {
		t.Fatalf("CT alert lacks the owner, serial or next step: %+v", alert)
	}
	var found struct {
		Serial, Issuer, Subject string
		NextStep                string `json:"next_step"`
	}
	if err := json.Unmarshal(ctFindings.Items[0].Metadata, &found); err != nil || found.Serial == "" || found.Issuer == "" ||
		found.Subject == "" || found.NextStep != ctmonitor.UnexpectedNextStep {
		t.Fatalf("CT finding metadata = %s err=%v", ctFindings.Items[0].Metadata, err)
	}
	assertPrivateCTLogServed(t, h, tok)

	dir := tenantDriftRoot
	path := filepath.Join(dir, "leaf.pem")
	declared := []byte("declared certificate bytes")
	if err := os.WriteFile(path, []byte("drifted certificate bytes"), 0o600); err != nil {
		t.Fatalf("write drift fixture: %v", err)
	}
	driftRunID := createAndRunDiscoverySource(t, h, tok, "drift-fixture", "drift", map[string]any{
		"watched": []map[string]any{{
			"path":        path,
			"class":       "certificate",
			"fingerprint": drift.Fingerprint(declared),
			"mode":        "0600",
		}},
	})
	driftFindings := discoveryFindingsForRun(t, h, tok, driftRunID)
	if len(driftFindings.Items) != 1 {
		t.Fatalf("drift findings count = %d (%s), want 1", len(driftFindings.Items), driftFindings.Raw)
	}
	if f := driftFindings.Items[0]; f.Kind != "credential_drift" || f.Ref != path || !strings.Contains(f.Provenance, "drift:") {
		t.Fatalf("bad drift finding: %+v", f)
	}
	var meta struct {
		Type  string `json:"type"`
		Class string `json:"class"`
	}
	if err := json.Unmarshal(driftFindings.Items[0].Metadata, &meta); err != nil {
		t.Fatalf("decode drift metadata: %v (%s)", err, driftFindings.Items[0].Metadata)
	}
	if meta.Type != string(drift.Replaced) || meta.Class != "certificate" {
		t.Fatalf("drift metadata = %+v, want replaced certificate", meta)
	}
	driftAlert, foundDriftAlert := sink.AlertKind(notify.KindCredentialDrift)
	if !foundDriftAlert || driftAlert.Severity != notify.AlertSeverityCritical ||
		!strings.Contains(driftAlert.Detail, "replaced") || !strings.Contains(driftAlert.Detail, path) {
		t.Fatalf("drift alert lacks critical routing or a useful cause: found=%v alert=%+v", foundDriftAlert, driftAlert)
	}

	for _, eventType := range []string{"discovery.finding.recorded", "discovery.run.completed"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event", eventType)
		}
	}
}

// A log of one's own has a certificate from a private CA. Without that CA the
// run says that the certificate is not trusted; with it the log is read.
func assertPrivateCTLogServed(t *testing.T, h *servedHarness, tok string) {
	t.Helper()
	der, tbs, err := ctlogtest.IssueCert("private-log-hit", "shadow.example.com")
	if err != nil {
		t.Fatal(err)
	}
	logSrv := ctlogtest.NewTLSServer(ctlogtest.PrecertEntry(der, tbs))
	t.Cleanup(logSrv.Close)
	config := map[string]any{
		"logs": []string{logSrv.URL()}, "watched_domains": []string{"example.com"},
		"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, logSrv.URL())},
	}
	_, body := runNewDiscoverySource(t, h, tok, "ct-private-untrusted", "ct_log", config)
	if !strings.Contains(string(body), "not trusted (TLS failed)") || strings.Contains(string(body), "REDACTED") {
		t.Fatalf("run against an untrusted log = %s", body)
	}
	config["ca_bundle_pem"] = string(logSrv.CACertificatePEM())
	trusted := createAndRunDiscoverySource(t, h, tok, "ct-private-trusted", "ct_log", config)
	if got := discoveryFindingsForRun(t, h, tok, trusted); len(got.Items) != 1 {
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+trusted, tok, nil)
		t.Fatalf("trusted private log findings = %s; run = %d %s", got.Raw, status, body)
	}
}

func TestDriftAlertSeverityAndCauseContract(t *testing.T) {
	for _, tc := range []struct {
		kind     drift.Type
		severity string
		cause    string
	}{
		{drift.Deleted, notify.AlertSeverityCritical, "declared file is missing"},
		{drift.Replaced, notify.AlertSeverityCritical, "content differs from the declared fingerprint"},
		{drift.PermissionChanged, notify.AlertSeverityCritical, "permissions differ from the declared mode"},
		{drift.Relocated, notify.AlertSeverityWarning, "declared content moved to /moved/leaf.pem"},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			f := drift.Finding{Watched: drift.Watched{Path: "/watched/leaf.pem", Class: "certificate"}, Type: tc.kind, FoundAt: "/moved/leaf.pem"}
			if got := driftAlertSeverity(tc.kind); got != tc.severity {
				t.Fatalf("%s severity = %q, want %q", tc.kind, got, tc.severity)
			}
			if got := driftAlertDetail(f, drift.Event{}); !strings.Contains(got, string(tc.kind)) || !strings.Contains(got, tc.cause) {
				t.Fatalf("%s detail = %q, want type and %q", tc.kind, got, tc.cause)
			}
		})
	}
}

// TestServedDriftPlanPreviewIsExactAndEffectFree is the F18 preview oracle.
// The saved-source preflight and the executor must accept the same watched-file
// contract. Previewing it must not create a source, run, event, or external
// effect, and an incomplete watched record must fail before work can be queued.
func TestServedDriftPlanPreviewIsExactAndEffectFree(t *testing.T) {
	driftRoot, tenantDriftRoot := tenantDriftFixture(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.DriftRoots = []string{driftRoot} })
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	watchedPath := filepath.Join(tenantDriftRoot, "edge-cert.pem")

	beforeEvents := servedDiscoveryEventCount(t, h)
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", tok, map[string]any{
		"name": "edge certificate drift",
		"kind": "drift",
		"config": map[string]any{
			"watched": []map[string]any{{
				"path": watchedPath, "class": "certificate",
				"fingerprint": drift.Fingerprint([]byte("declared public certificate bytes")),
				"mode":        "0644",
			}},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("preview drift plan: status %d body %s", status, body)
	}
	var preview struct {
		Kind                  string   `json:"kind"`
		Ready                 bool     `json:"ready"`
		Execution             string   `json:"execution"`
		ConnectionOrigin      string   `json:"connection_origin"`
		NormalizedTargets     []string `json:"normalized_targets"`
		NormalizedTargetCount int      `json:"normalized_target_count"`
		Concurrency           int      `json:"concurrency"`
		QueueDepth            int      `json:"queue_depth"`
		Permission            string   `json:"permission"`
		DataHandling          string   `json:"data_handling"`
		SideEffects           bool     `json:"side_effects"`
		BlockedReasons        []string `json:"blocked_reasons"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode drift preview: %v (%s)", err, body)
	}
	if preview.Kind != "drift" || !preview.Ready || preview.Execution != "control plane" ||
		preview.ConnectionOrigin != "control plane" || preview.NormalizedTargetCount != 1 ||
		len(preview.NormalizedTargets) != 1 || preview.NormalizedTargets[0] != watchedPath ||
		preview.Concurrency != 1 || preview.QueueDepth <= 0 || preview.Permission != "discovery:write" ||
		preview.DataHandling == "" || preview.SideEffects || len(preview.BlockedReasons) != 0 {
		t.Fatalf("drift preview = %+v, want one exact ready state-free watched path", preview)
	}
	if got := servedDiscoveryEventCount(t, h); got != beforeEvents {
		t.Fatalf("discovery events after preview = %d, want unchanged %d", got, beforeEvents)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/sources?limit=10", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("sources after preview: status %d body %s, want none", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs?limit=10", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("runs after preview: status %d body %s, want none", status, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", tok, map[string]any{
		"name": "incomplete drift watch",
		"kind": "drift",
		"config": map[string]any{
			"watched": []map[string]any{{"path": watchedPath, "class": "certificate"}},
		},
	})
	if status != http.StatusBadRequest || !strings.Contains(string(body), "requires path, class, and fingerprint") {
		t.Fatalf("incomplete drift preview: status %d body %s, want bounded 400 before queueing", status, body)
	}
	if got := servedDiscoveryEventCount(t, h); got != beforeEvents {
		t.Fatalf("discovery events after rejected preview = %d, want unchanged %d", got, beforeEvents)
	}
}

// TestServedCTPlanPreviewIsExactAndEffectFree is the F17 preview oracle. The
// exact watched domains and log endpoints accepted by the CT executor must be
// normalized by the server before the console can expose Save and run. Preview
// may read tenant authority, but cannot create a source, run, event, checkpoint,
// finding, outbox alert, or external CT request.
func TestServedCTPlanPreviewIsExactAndEffectFree(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(*Deps) {})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	beforeEvents := servedDiscoveryEventCount(t, h)
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", tok, map[string]any{
		"name": "public certificate watch",
		"kind": "ct_log",
		"config": map[string]any{
			"watched_domains": []string{"Payments.Example.com.", "example.com", "example.com"},
			"logs":            []string{"https://ct-b.example.test/log", "https://ct-a.example.test/log", "https://ct-a.example.test/log"},
			"max_batch":       25,
		},
	})
	if status != http.StatusOK {
		t.Fatalf("preview CT plan: status %d body %s", status, body)
	}
	var preview struct {
		Kind                  string   `json:"kind"`
		Ready                 bool     `json:"ready"`
		Protocol              string   `json:"protocol"`
		Execution             string   `json:"execution"`
		ConnectionOrigin      string   `json:"connection_origin"`
		NormalizedTargets     []string `json:"normalized_targets"`
		NormalizedTargetCount int      `json:"normalized_target_count"`
		ChildJobCount         int      `json:"child_job_count"`
		Concurrency           int      `json:"concurrency"`
		QueueDepth            int      `json:"queue_depth"`
		Permission            string   `json:"permission"`
		DataHandling          string   `json:"data_handling"`
		SideEffects           bool     `json:"side_effects"`
		BlockedReasons        []string `json:"blocked_reasons"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode CT preview: %v (%s)", err, body)
	}
	wantTargets := []string{
		"domain:example.com",
		"domain:payments.example.com",
		"log:https://ct-a.example.test/log",
		"log:https://ct-b.example.test/log",
	}
	if preview.Kind != "ct_log" || !preview.Ready || preview.Protocol != "RFC 6962" ||
		preview.Execution != "control plane" || preview.ConnectionOrigin != "control plane" ||
		preview.NormalizedTargetCount != len(wantTargets) || strings.Join(preview.NormalizedTargets, "|") != strings.Join(wantTargets, "|") ||
		preview.ChildJobCount != 2 || preview.Concurrency != 1 || preview.QueueDepth <= 0 ||
		preview.Permission != "discovery:write" || preview.DataHandling == "" || preview.SideEffects || len(preview.BlockedReasons) != 0 {
		t.Fatalf("CT preview = %+v, want exact ready state-free domains and logs", preview)
	}
	if got := servedDiscoveryEventCount(t, h); got != beforeEvents {
		t.Fatalf("discovery events after CT preview = %d, want unchanged %d", got, beforeEvents)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/sources?limit=10", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("sources after CT preview: status %d body %s, want none", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs?limit=10", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("runs after CT preview: status %d body %s, want none", status, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", tok, map[string]any{
		"name":   "incomplete CT watch",
		"kind":   "ct_log",
		"config": map[string]any{"watched_domains": []string{"example.com"}},
	})
	if status != http.StatusBadRequest || !strings.Contains(string(body), "logs must include at least one CT log URL") {
		t.Fatalf("incomplete CT preview: status %d body %s, want bounded 400 before queueing", status, body)
	}
	if got := servedDiscoveryEventCount(t, h); got != beforeEvents {
		t.Fatalf("discovery events after rejected CT preview = %d, want unchanged %d", got, beforeEvents)
	}
}

func servedDiscoveryEventCount(t *testing.T, h *servedHarness) int {
	t.Helper()
	count := 0
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == h.tenant && strings.HasPrefix(event.Type, "discovery.") {
			count++
		}
		return nil
	}); err != nil {
		t.Fatalf("replay discovery events: %v", err)
	}
	return count
}

func TestServedCTMonitoringDashboardConfiguresWatchlistAndFindings(t *testing.T) {
	secret := []byte("served-ct-monitoring-dashboard-secret")
	sink := newServedWebhookSink(t, secret)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{
			webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	shadowDER, shadowTBS, err := ctlogtest.IssueCert("shadow", "shadow.example.com")
	if err != nil {
		t.Fatal(err)
	}
	logSrv := ctlogtest.NewServer(ctlogtest.PrecertEntry(shadowDER, shadowTBS))
	t.Cleanup(logSrv.Close)

	status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/discovery/ct-monitoring", tok, "trace-004-ct-monitoring", map[string]any{
		"name":                   "public-ct-watch",
		"logs":                   []string{logSrv.URL()},
		"watched_domains":        []string{"example.com"},
		"max_batch":              25,
		"run_now":                true,
		"allow_private_endpoint": true,
		"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, logSrv.URL())},
	})
	if status != http.StatusOK {
		t.Fatalf("configure CT monitoring: status %d body %s", status, body)
	}
	var configured struct {
		Capability string `json:"capability"`
		Poll       int    `json:"poll_interval_seconds"`
		Source     struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Name   string `json:"name"`
			Config struct {
				Logs           []string `json:"logs"`
				WatchedDomains []string `json:"watched_domains"`
				MaxBatch       int      `json:"max_batch"`
			} `json:"config"`
		} `json:"source"`
		Run struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"run"`
	}
	if err := json.Unmarshal(body, &configured); err != nil {
		t.Fatalf("decode configured CT monitoring: %v (%s)", err, body)
	}
	if configured.Capability != "F17" || configured.Source.ID == "" || configured.Source.Kind != "ct_log" || configured.Source.Name != "public-ct-watch" || configured.Run.Status != "queued" {
		t.Fatalf("bad configured CT monitoring response: %+v", configured)
	}
	// Saving the watchlist is enough to have the logs read again later.
	if schedule, err := h.store.GetDiscoveryScheduleByName(t.Context(), h.tenant, "public-ct-watch polling"); configured.Poll != 300 || err != nil ||
		schedule.SourceID != configured.Source.ID || schedule.IntervalSeconds != 300 || !schedule.Enabled {
		t.Fatalf("CT source has no schedule of its own: poll=%d schedule=%+v err=%v", configured.Poll, schedule, err)
	}
	if len(configured.Source.Config.Logs) != 1 || configured.Source.Config.Logs[0] != logSrv.URL() || len(configured.Source.Config.WatchedDomains) != 1 || configured.Source.Config.WatchedDomains[0] != "example.com" || configured.Source.Config.MaxBatch != 25 {
		t.Fatalf("CT source config not round-tripped: %+v", configured.Source.Config)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain CT monitoring run: %v", err)
	}
	ctFindings := discoveryFindingsForRun(t, h, tok, configured.Run.ID)
	if len(ctFindings.Items) != 1 || ctFindings.Items[0].Kind != "ct_unexpected_issuance" {
		t.Fatalf("CT findings = %+v raw=%s, want one unexpected issuance", ctFindings.Items, ctFindings.Raw)
	}
	if sink.Accepted() != 1 || sink.LastAlert().Kind != notify.KindUnexpectedIssuance {
		t.Fatalf("CT alert not delivered through outbox-backed notification: accepted=%d alert=%+v", sink.Accepted(), sink.LastAlert())
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/ct-monitoring", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get CT monitoring: status %d body %s", status, body)
	}
	var dashboard struct {
		Capability     string   `json:"capability"`
		WatchedDomains []string `json:"watched_domains"`
		Logs           []struct {
			URL       string `json:"url"`
			NextIndex int64  `json:"next_index"`
		} `json:"logs"`
		OutboxBackedAlerts bool `json:"outbox_backed_alerts"`
		Run                struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"run"`
		Summary struct {
			SourceCount         int `json:"source_count"`
			WatchedDomainCount  int `json:"watched_domain_count"`
			LogCount            int `json:"log_count"`
			FindingCount        int `json:"finding_count"`
			UnexpectedIssuance  int `json:"unexpected_issuance_count"`
			OpenFindingCount    int `json:"open_finding_count"`
			OutboxAlertChannels int `json:"outbox_alert_channel_count"`
		} `json:"summary"`
		Findings []struct {
			Kind string `json:"kind"`
			Ref  string `json:"ref"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(body, &dashboard); err != nil {
		t.Fatalf("decode CT monitoring dashboard: %v (%s)", err, body)
	}
	if dashboard.Capability != "F17" || !dashboard.OutboxBackedAlerts || !containsString(dashboard.WatchedDomains, "example.com") || len(dashboard.Logs) != 1 || dashboard.Logs[0].URL != logSrv.URL() || dashboard.Logs[0].NextIndex < 1 {
		t.Fatalf("bad CT monitoring dashboard state: %+v", dashboard)
	}
	if dashboard.Run.ID != configured.Run.ID || dashboard.Run.Status != "succeeded" {
		t.Fatalf("latest durable CT run = %+v, want succeeded run %s after refresh", dashboard.Run, configured.Run.ID)
	}
	if dashboard.Summary.SourceCount != 1 || dashboard.Summary.WatchedDomainCount != 1 || dashboard.Summary.LogCount != 1 || dashboard.Summary.FindingCount != 1 || dashboard.Summary.UnexpectedIssuance != 1 || dashboard.Summary.OpenFindingCount != 1 || dashboard.Summary.OutboxAlertChannels != 1 {
		t.Fatalf("bad CT monitoring dashboard summary: %+v", dashboard.Summary)
	}
	if len(dashboard.Findings) != 1 || dashboard.Findings[0].Kind != "ct_unexpected_issuance" || !strings.Contains(dashboard.Findings[0].Ref, "shadow.example.com") {
		t.Fatalf("bad CT dashboard findings: %+v", dashboard.Findings)
	}
}

// AUD-70: a dead configured endpoint is replaceable through the exact served
// watchlist operation. The failed checkpoint remains audit-readable, but only
// the working RFC 6962 fixture is active and the second aggregate run is green.
func TestAUD70ServedCTWatchlistReplacementRetiresDeadLogAndRecovers(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	dead := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(dead.Close)
	leafDER, leafTBS, err := ctlogtest.IssueCert("replacement", "replacement.example.com")
	if err != nil {
		t.Fatal(err)
	}
	working := ctlogtest.NewServer(ctlogtest.PrecertEntry(leafDER, leafTBS))
	t.Cleanup(working.Close)

	put := func(idempotencyKey, logURL string) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/discovery/ct-monitoring", tok, idempotencyKey, map[string]any{
			"name":                   "aud70-replaceable-watch",
			"logs":                   []string{logURL},
			"watched_domains":        []string{"example.com"},
			"max_batch":              25,
			"run_now":                true,
			"allow_private_endpoint": true,
			"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, logURL)},
		})
		if status != http.StatusOK {
			t.Fatalf("replace CT watchlist with %s: status=%d body=%s", logURL, status, body)
		}
		var response struct {
			Run struct {
				ID string `json:"id"`
			} `json:"run"`
		}
		if err := json.Unmarshal(body, &response); err != nil || response.Run.ID == "" {
			t.Fatalf("decode CT replacement response: run=%+v err=%v body=%s", response.Run, err, body)
		}
		return response.Run.ID
	}
	readRun := func(runID string) store.DiscoveryRun {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+runID, tok, nil)
		if status != http.StatusOK {
			t.Fatalf("read CT run %s: status=%d body=%s", runID, status, body)
		}
		var run store.DiscoveryRun
		if err := json.Unmarshal(body, &run); err != nil {
			t.Fatalf("decode CT run %s: %v body=%s", runID, err, body)
		}
		return run
	}

	failedRunID := put("aud70-dead-watch", dead.URL)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain dead CT run: %v", err)
	}
	failedRun := readRun(failedRunID)
	if failedRun.Status != "failed" || failedRun.Targets != 1 || failedRun.Failed != 1 || !strings.Contains(failedRun.Error, "HTTP 404") || strings.Contains(failedRun.Error, dead.URL) {
		t.Fatalf("dead CT run = %+v, want one failed log with its answer and without its address", failedRun)
	}

	workingRunID := put("aud70-working-watch", working.URL())
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain replacement CT run: %v", err)
	}
	workingRun := readRun(workingRunID)
	if workingRun.Status != "succeeded" || workingRun.Targets != 1 || workingRun.Failed != 0 || workingRun.Discovered != 1 {
		t.Fatalf("replacement CT run = %+v, want one successful active log", workingRun)
	}
	completionByRun := map[string]projections.DiscoveryRunCompleted{}
	if err := h.log.Replay(context.Background(), 0, func(event events.Event) error {
		if event.Type != projections.EventDiscoveryRunCompleted || event.TenantID != h.tenant {
			return nil
		}
		var completed projections.DiscoveryRunCompleted
		if err := json.Unmarshal(event.Data, &completed); err != nil {
			return err
		}
		if completed.ID == failedRunID || completed.ID == workingRunID {
			if event.SchemaVersion != projections.DiscoveryDiagnosticsSchemaVersion {
				t.Fatalf("CT completion %s schema = %d, want classified per-target v%d", completed.ID, event.SchemaVersion, projections.DiscoveryDiagnosticsSchemaVersion)
			}
			completionByRun[completed.ID] = completed
		}
		return nil
	}); err != nil {
		t.Fatalf("replay CT completion evidence: %v", err)
	}
	if result := completionByRun[failedRunID].TargetResults; len(result) != 1 || result[0].Target != dead.URL || result[0].Status != "failed" || !strings.Contains(result[0].Error, "HTTP 404") {
		t.Fatalf("dead completion target evidence = %+v", result)
	}
	if result := completionByRun[workingRunID].TargetResults; len(result) != 1 || result[0].Target != working.URL() || result[0].Status != "succeeded" || result[0].Cursor != 1 || result[0].Error != "" {
		t.Fatalf("working completion target evidence = %+v", result)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("rebuild reconciled CT authority from immutable history: %v", err)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/ct-monitoring", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("read reconciled CT monitoring: status=%d body=%s", status, body)
	}
	var monitoring struct {
		Logs []struct {
			URL       string `json:"url"`
			NextIndex int64  `json:"next_index"`
			Status    string `json:"status"`
			LastError string `json:"last_error"`
		} `json:"logs"`
		RetiredLogs []struct {
			URL       string     `json:"url"`
			NextIndex int64      `json:"next_index"`
			Status    string     `json:"status"`
			LastError string     `json:"last_error"`
			RetiredAt *time.Time `json:"retired_at"`
		} `json:"retired_logs"`
		Summary struct {
			LogCount        int `json:"log_count"`
			RetiredLogCount int `json:"retired_log_count"`
			FailedLogCount  int `json:"failed_log_count"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(body, &monitoring); err != nil {
		t.Fatalf("decode reconciled CT monitoring: %v body=%s", err, body)
	}
	if len(monitoring.Logs) != 1 || monitoring.Logs[0].URL != working.URL() || monitoring.Logs[0].NextIndex != 1 || monitoring.Logs[0].Status != "succeeded" || monitoring.Logs[0].LastError != "" {
		t.Fatalf("active CT logs = %+v, want only successful replacement", monitoring.Logs)
	}
	if len(monitoring.RetiredLogs) != 1 || monitoring.RetiredLogs[0].URL != dead.URL || monitoring.RetiredLogs[0].Status != "failed" || !strings.Contains(monitoring.RetiredLogs[0].LastError, "HTTP 404") || monitoring.RetiredLogs[0].RetiredAt == nil {
		t.Fatalf("retired CT audit = %+v, want failed dead log with retirement evidence", monitoring.RetiredLogs)
	}
	if monitoring.Summary.LogCount != 1 || monitoring.Summary.RetiredLogCount != 1 || monitoring.Summary.FailedLogCount != 0 {
		t.Fatalf("reconciled CT summary = %+v", monitoring.Summary)
	}
}

func TestServedDriftRemediationDashboardRecordsOperatorDecision(t *testing.T) {
	driftRoot, dir := tenantDriftFixture(t)
	// CR-415 requires a separate operator grant for the file the dashboard
	// watches. Grant only this test's disposable directory.
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.DriftRoots = []string{driftRoot} })
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")

	path := filepath.Join(dir, "leaf.pem")
	declared := []byte("declared certificate bytes")
	if err := os.WriteFile(path, []byte("drifted certificate bytes"), 0o600); err != nil {
		t.Fatalf("write drift fixture: %v", err)
	}
	driftRunID := createAndRunDiscoverySource(t, h, tok, "trace-005-drift-watch", "drift", map[string]any{
		"watched": []map[string]any{{
			"path":        path,
			"class":       "certificate",
			"fingerprint": drift.Fingerprint(declared),
			"mode":        "0600",
		}},
	})
	driftFindings := discoveryFindingsForRun(t, h, tok, driftRunID)
	if len(driftFindings.Items) != 1 {
		t.Fatalf("drift findings count = %d (%s), want 1", len(driftFindings.Items), driftFindings.Raw)
	}
	findingID := driftFindings.Items[0].ID
	if findingID == "" {
		t.Fatalf("drift finding did not expose an id: %+v raw=%s", driftFindings.Items[0], driftFindings.Raw)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/drift-remediation", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get drift remediation dashboard: status %d body %s", status, body)
	}
	var dashboard struct {
		Capability string `json:"capability"`
		Summary    struct {
			SourceCount       int `json:"source_count"`
			FindingCount      int `json:"finding_count"`
			OpenFindingCount  int `json:"open_finding_count"`
			ReplacedCount     int `json:"replaced_count"`
			CertificateCount  int `json:"certificate_count"`
			RemediationQueued int `json:"remediation_decision_count"`
		} `json:"summary"`
		Findings []struct {
			FindingID          string   `json:"finding_id"`
			Ref                string   `json:"ref"`
			DriftType          string   `json:"drift_type"`
			CredentialClass    string   `json:"credential_class"`
			TriageStatus       string   `json:"triage_status"`
			RecommendedAction  string   `json:"recommended_action"`
			AvailableDecisions []string `json:"available_decisions"`
			EvidenceRefs       []string `json:"evidence_refs"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(body, &dashboard); err != nil {
		t.Fatalf("decode drift remediation dashboard: %v (%s)", err, body)
	}
	if dashboard.Capability != "F18" || dashboard.Summary.SourceCount != 1 || dashboard.Summary.FindingCount != 1 || dashboard.Summary.OpenFindingCount != 1 || dashboard.Summary.ReplacedCount != 1 || dashboard.Summary.CertificateCount != 1 {
		t.Fatalf("bad drift dashboard summary: capability=%s summary=%+v", dashboard.Capability, dashboard.Summary)
	}
	if len(dashboard.Findings) != 1 {
		t.Fatalf("drift dashboard findings = %+v, want one", dashboard.Findings)
	}
	row := dashboard.Findings[0]
	if row.FindingID != findingID || row.Ref != path || row.DriftType != string(drift.Replaced) || row.CredentialClass != "certificate" || row.TriageStatus != "unmanaged" {
		t.Fatalf("bad drift dashboard row: %+v", row)
	}
	if row.RecommendedAction == "" || !containsString(row.AvailableDecisions, "investigate") || !containsString(row.EvidenceRefs, "discovery.finding:"+findingID) {
		t.Fatalf("drift dashboard row lacks remediation/evidence affordances: %+v", row)
	}
	headBeforeInvalidDecision, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/discovery/drift-remediation/"+findingID+"/decision", tok,
		"trace-invalid-drift-managed-id", map[string]any{"decision": "mark_managed", "managed_identity_id": "not-a-uuid"})
	if status != http.StatusBadRequest {
		t.Fatalf("invalid drift managed ID status %d, want 400: %s", status, body)
	}
	if headAfter, err := h.log.LastSequence(t.Context()); err != nil || headAfter != headBeforeInvalidDecision {
		t.Fatalf("invalid drift managed ID appended an event: head %d -> %d, err %v", headBeforeInvalidDecision, headAfter, err)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/discovery/drift-remediation/"+findingID+"/decision", tok, "trace-005-drift-decision", map[string]any{
		"decision": "investigate",
		"reason":   "rotate certificate on affected host before accepting the new fingerprint",
		"owner":    "platform",
		"tags":     []string{"rotation-ticket"},
	})
	if status != http.StatusOK {
		t.Fatalf("record drift remediation decision: status %d body %s", status, body)
	}
	var decision struct {
		Decision     string   `json:"decision"`
		EvidenceRefs []string `json:"evidence_refs"`
		Finding      struct {
			FindingID    string `json:"finding_id"`
			TriageStatus string `json:"triage_status"`
			TriageReason string `json:"triage_reason"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(body, &decision); err != nil {
		t.Fatalf("decode drift remediation decision: %v (%s)", err, body)
	}
	if decision.Decision != "investigate" || decision.Finding.FindingID != findingID || decision.Finding.TriageStatus != "investigating" || !strings.Contains(decision.Finding.TriageReason, "rotate certificate") {
		t.Fatalf("bad drift remediation decision response: %+v", decision)
	}
	if !containsString(decision.EvidenceRefs, "event:discovery.finding.triage_changed") || !h.hasEvent(t, "discovery.finding.triage_changed") {
		t.Fatalf("drift remediation decision lacks audit/event evidence: %+v", decision.EvidenceRefs)
	}
}

// CAP-REV-05 acceptance: rogue and non-compliant certificate detection is served
// as a tenant-scoped posture, not only as CT plumbing. The proof runs the real
// CT discovery worker, records a ct_unexpected_issuance finding and notification
// outbox alert, seeds one weak/long-lived external cert, then verifies the API
// enumerates both as actionable certificate findings without exposing DER/key
// material.
func TestServedRogueCertificateDetectionCAPREV05EndToEnd(t *testing.T) {
	secret := []byte("served-rogue-cert-webhook-test-secret")
	sink := newServedWebhookSink(t, secret)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{
			webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "discovery:read", "discovery:write", string(authz.PrivateEgress))

	now := time.Now().UTC()
	notBefore := now.Add(-24 * time.Hour)
	notAfter := now.Add(900 * 24 * time.Hour)
	if _, err := h.store.UpsertCertificate(t.Context(), store.Certificate{
		TenantID:           h.tenant,
		Subject:            "CN=legacy.external.example.com",
		SANs:               []string{"legacy.external.example.com"},
		Issuer:             "CN=External Legacy CA",
		Serial:             "1001",
		Fingerprint:        "legacy-weak-fp",
		KeyAlgorithm:       "RSA-1024",
		NotBefore:          &notBefore,
		NotAfter:           &notAfter,
		DeploymentLocation: "f5:/Common/legacy",
		Source:             "import",
	}); err != nil {
		t.Fatalf("seed weak external certificate: %v", err)
	}

	shadowDER, shadowTBS, err := ctlogtest.IssueCert("shadow", "shadow.example.com")
	if err != nil {
		t.Fatal(err)
	}
	logSrv := ctlogtest.NewServer(ctlogtest.PrecertEntry(shadowDER, shadowTBS))
	t.Cleanup(logSrv.Close)

	ctRunID := createAndRunDiscoverySource(t, h, tok, "cap-rev-05-ct", "ct_log", map[string]any{
		"logs":                   []string{logSrv.URL()},
		"watched_domains":        []string{"example.com"},
		"allow_private_endpoint": true,
		"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, logSrv.URL())},
	})
	ctFindings := discoveryFindingsForRun(t, h, tok, ctRunID)
	if len(ctFindings.Items) != 1 || ctFindings.Items[0].Kind != "ct_unexpected_issuance" {
		t.Fatalf("CT findings = %+v raw=%s, want one unexpected issuance", ctFindings.Items, ctFindings.Raw)
	}
	if sink.Accepted() != 1 || sink.LastAlert().Kind != notify.KindUnexpectedIssuance {
		t.Fatalf("CT notification outbox delivery not observed: accepted=%d alert=%+v", sink.Accepted(), sink.LastAlert())
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/revocation/rogue-certificates", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list rogue certificates = %d, want 200; body=%s", status, body)
	}
	var posture struct {
		Capability string `json:"capability"`
		Summary    struct {
			TotalAnalyzed      int `json:"total_analyzed"`
			Findings           int `json:"findings"`
			Rogue              int `json:"rogue"`
			NonCompliant       int `json:"non_compliant"`
			CTUnexpected       int `json:"ct_unexpected"`
			WeakKey            int `json:"weak_key"`
			LifetimeViolations int `json:"lifetime_violations"`
			OwnerMissing       int `json:"owner_missing"`
			Critical           int `json:"critical"`
			High               int `json:"high"`
		} `json:"summary"`
		Findings []struct {
			Kind           string   `json:"kind"`
			PolicyStatus   string   `json:"policy_status"`
			Subject        string   `json:"subject"`
			Source         string   `json:"source"`
			FindingTypes   []string `json:"finding_types"`
			Severity       string   `json:"severity"`
			RiskScore      int      `json:"risk_score"`
			Recommendation string   `json:"recommendation"`
			EvidenceRefs   []string `json:"evidence_refs"`
			LogURL         string   `json:"log_url"`
		} `json:"findings"`
		EvidenceRefs []string `json:"evidence_refs"`
	}
	if err := json.Unmarshal(body, &posture); err != nil {
		t.Fatalf("decode CAP-REV-05 posture: %v body=%s", err, body)
	}
	if posture.Capability != "CAP-REV-05" || posture.Summary.TotalAnalyzed < 2 || posture.Summary.Findings != 2 {
		t.Fatalf("bad CAP-REV-05 summary %+v capability=%s", posture.Summary, posture.Capability)
	}
	if posture.Summary.Rogue != 1 || posture.Summary.NonCompliant != 1 || posture.Summary.CTUnexpected != 1 || posture.Summary.WeakKey != 1 || posture.Summary.LifetimeViolations != 1 || posture.Summary.OwnerMissing != 1 {
		t.Fatalf("wrong CAP-REV-05 classification counts: %+v", posture.Summary)
	}
	byKind := map[string]struct {
		PolicyStatus   string
		Subject        string
		Source         string
		FindingTypes   []string
		Severity       string
		RiskScore      int
		Recommendation string
		EvidenceRefs   []string
		LogURL         string
	}{}
	for _, finding := range posture.Findings {
		byKind[finding.Kind] = struct {
			PolicyStatus   string
			Subject        string
			Source         string
			FindingTypes   []string
			Severity       string
			RiskScore      int
			Recommendation string
			EvidenceRefs   []string
			LogURL         string
		}{
			PolicyStatus: finding.PolicyStatus, Subject: finding.Subject, Source: finding.Source, FindingTypes: finding.FindingTypes,
			Severity: finding.Severity, RiskScore: finding.RiskScore, Recommendation: finding.Recommendation, EvidenceRefs: finding.EvidenceRefs, LogURL: finding.LogURL,
		}
		if strings.Contains(string(body), "BEGIN") || strings.Contains(string(body), "PRIVATE KEY") {
			t.Fatalf("CAP-REV-05 response leaked PEM/key material: %s", body)
		}
	}
	rogue, ok := byKind["rogue_certificate"]
	if !ok || rogue.PolicyStatus != "rogue" || rogue.Source != "ct_log" || rogue.LogURL == "" || !containsString(rogue.FindingTypes, "ct_unexpected_issuance") || rogue.Severity != "critical" || len(rogue.EvidenceRefs) < 2 {
		t.Fatalf("bad rogue certificate finding: %+v", rogue)
	}
	nonCompliant, ok := byKind["non_compliant_certificate"]
	if !ok || nonCompliant.PolicyStatus != "non_compliant" || nonCompliant.Subject != "CN=legacy.external.example.com" || !containsString(nonCompliant.FindingTypes, "weak_key_algorithm") || !containsString(nonCompliant.FindingTypes, "lifetime_exceeds_policy") || !containsString(nonCompliant.FindingTypes, "owner_missing") || nonCompliant.RiskScore < 80 {
		t.Fatalf("bad non-compliant certificate finding: %+v", nonCompliant)
	}
	if !h.hasEvent(t, "discovery.finding.recorded") || !h.hasEvent(t, "discovery.run.completed") {
		t.Fatal("missing discovery event evidence for CAP-REV-05")
	}
}

func createAndRunDiscoverySource(t *testing.T, h *servedHarness, tok, name, kind string, cfg map[string]any) string {
	t.Helper()
	id, body := runNewDiscoverySource(t, h, tok, name, kind, cfg)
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
		t.Fatalf("%s discovery run = %+v, want one successful finding", kind, completed)
	}
	return id
}

// runNewDiscoverySource saves a source, runs it once and returns the run's ID
// and its record.
func runNewDiscoverySource(t *testing.T, h *servedHarness, tok, name, kind string, cfg map[string]any) (string, []byte) {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{
		"name":   name,
		"kind":   kind,
		"config": cfg,
	})
	if status != http.StatusCreated {
		t.Fatalf("create %s discovery source: status %d body %s", kind, status, body)
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &source); err != nil {
		t.Fatalf("decode source: %v (%s)", err, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{
		"source_id": source.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("start %s discovery run: status %d body %s", kind, status, body)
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
		t.Fatalf("drain %s discovery outbox: %v", kind, err)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+queued.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get %s discovery run: status %d body %s", kind, status, body)
	}
	return queued.ID, body
}

// TestServedCTMonitoringWatchesIPAddressesN10L2 is N10-L2: a CIDR range on
// the CT watchlist catches a logged certificate issued for an IP address in
// it, and the finding names that address and the range; a certificate for an
// address outside every watched entry is not caught, and a range matching
// every address is refused.
func TestServedCTMonitoringWatchesIPAddressesN10L2(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))

	inRange, _, err := ctlogtest.IssueCertWithIPs("edge", []net.IP{net.ParseIP("203.0.113.9")})
	if err != nil {
		t.Fatal(err)
	}
	outside, _, err := ctlogtest.IssueCertWithIPs("elsewhere", []net.IP{net.ParseIP("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	logSrv := ctlogtest.NewServer(ctlogtest.X509Entry(inRange), ctlogtest.X509Entry(outside))
	t.Cleanup(logSrv.Close)

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", tok, map[string]any{
		"name": "edge-ct-watch", "kind": "ct_log",
		"config": map[string]any{"watched_domains": []string{"example.com", "203.0.113.77/24", "198.51.100.7"}, "logs": []string{"https://ct.example.test/log"}},
	})
	if status != http.StatusOK {
		t.Fatalf("preview CT plan: status %d body %s", status, body)
	}
	var preview struct {
		NormalizedTargets []string `json:"normalized_targets"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(preview.NormalizedTargets, "|"), "ip:198.51.100.7|range:203.0.113.0/24|domain:example.com|log:https://ct.example.test/log"; got != want {
		t.Fatalf("preview targets = %s; want %s", got, want)
	}

	configure := func(key string, watched []string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPut, "/api/v1/discovery/ct-monitoring", tok, key, map[string]any{
			"name":                   "edge-ct-watch",
			"logs":                   []string{logSrv.URL()},
			"watched_domains":        watched,
			"run_now":                true,
			"allow_private_endpoint": true,
			"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, logSrv.URL())},
		})
	}
	if status, body := configure("n10l2-every-address", []string{"0.0.0.0/0"}); status != http.StatusBadRequest || !strings.Contains(string(body), "matches every address") {
		t.Fatalf("a range matching every address: status %d body %s", status, body)
	}
	status, body = configure("n10l2-watch", []string{"example.com", "203.0.113.0/24"})
	if status != http.StatusOK {
		t.Fatalf("configure CT monitoring: status %d body %s", status, body)
	}
	var configured struct {
		Source struct {
			Config struct {
				WatchedDomains []string `json:"watched_domains"`
			} `json:"config"`
		} `json:"source"`
		Run struct {
			ID string `json:"id"`
		} `json:"run"`
	}
	if err := json.Unmarshal(body, &configured); err != nil {
		t.Fatalf("decode configured CT monitoring: %v (%s)", err, body)
	}
	if !containsString(configured.Source.Config.WatchedDomains, "203.0.113.0/24") {
		t.Fatalf("watchlist = %v", configured.Source.Config.WatchedDomains)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain CT monitoring run: %v", err)
	}
	found := discoveryFindingsForRun(t, h, tok, configured.Run.ID)
	if len(found.Items) != 1 || found.Items[0].Kind != "ct_unexpected_issuance" || found.Items[0].Ref != "203.0.113.9" {
		t.Fatalf("CT findings = %+v raw=%s, want one for 203.0.113.9", found.Items, found.Raw)
	}
	var meta struct {
		IPAddresses   []string `json:"ip_addresses"`
		MatchedDomain string   `json:"matched_domain"`
	}
	if err := json.Unmarshal(found.Items[0].Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if len(meta.IPAddresses) != 1 || meta.IPAddresses[0] != "203.0.113.9" || meta.MatchedDomain != "203.0.113.0/24" {
		t.Fatalf("finding metadata = %+v", meta)
	}
}

type servedDiscoveryFindingList struct {
	Raw   []byte
	Items []struct {
		ID          string          `json:"id"`
		Kind        string          `json:"kind"`
		Ref         string          `json:"ref"`
		Provenance  string          `json:"provenance"`
		Fingerprint string          `json:"fingerprint"`
		Metadata    json.RawMessage `json:"metadata"`
	} `json:"items"`
}

func discoveryFindingsForRun(t *testing.T, h *servedHarness, tok, runID string) servedDiscoveryFindingList {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+runID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list discovery findings: status %d body %s", status, body)
	}
	var out servedDiscoveryFindingList
	out.Raw = body
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode discovery findings: %v (%s)", err, body)
	}
	return out
}

// A42: a tenant's active lifecycle policy may declare certificate_posture
// rules; the rogue listing evaluates them over the inventory and reports each
// violation as a finding, naming the module that produced it.
func TestServedRogueCertificatesEvaluateTenantPostureRules(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnablePolicyGate = true
	})
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	author := seedScopedTokenSubject(t, h.store, h.tenant, "posture-author@example.test", "policy:read", "policy:write")
	now := time.Now().UTC()
	notBefore, notAfter := now.Add(-time.Hour), now.Add(60*24*time.Hour)
	owner, err := h.store.CreateOwner(t.Context(), store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "posture-vendor"})
	if err != nil {
		t.Fatal(err)
	}
	ownerID := owner.ID
	if _, err := h.store.UpsertCertificate(t.Context(), store.Certificate{
		TenantID: h.tenant, Subject: "CN=vendor.example.test", SANs: []string{"vendor.example.test"},
		Issuer: "CN=Untrusted Vendor CA", Serial: "2002", Fingerprint: "vendor-leaf-fp", KeyAlgorithm: "ECDSA-P256",
		NotBefore: &notBefore, NotAfter: &notAfter, OwnerID: &ownerID, Source: "import",
	}); err != nil {
		t.Fatal(err)
	}
	listPosture := func() (int, []byte) {
		return secretsReq(t, h, http.MethodGet, "/api/v1/revocation/rogue-certificates", reader, nil)
	}
	status, body := listPosture()
	if status != http.StatusOK || bytes.Contains(body, []byte("customer_policy:")) {
		t.Fatalf("before any posture rule: %d %s; want no policy findings", status, body)
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", author, "a42-policy-create", map[string]any{
		"kind": "lifecycle", "description": "Forbid vendor CA leaves", "change_ref": "github:security/posture#1",
		"evidence_refs": []string{"pr:posture-1"},
		"module": policy.BaseModule + `
certificate_posture contains {"rule": "vendor-ca-forbidden", "severity": "high", "reason": "leaves from the vendor CA are not sanctioned"} if {
	input.action == "certificate_posture"
	input.certificate.issuer == "CN=Untrusted Vendor CA"
}
`,
	})
	if status != http.StatusCreated {
		t.Fatalf("create posture policy version = %d %s", status, raw)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &created); err != nil || created.ID == "" {
		t.Fatal(err)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions/"+created.ID+"/activate", author, "a42-policy-activate",
		map[string]any{"reason": "posture rules reviewed", "evidence_refs": []string{"pr:posture-1"}})
	if status != http.StatusOK {
		t.Fatalf("activate posture policy = %d %s", status, raw)
	}
	status, body = listPosture()
	if status != http.StatusOK {
		t.Fatalf("list after posture rule = %d %s", status, body)
	}
	var posture struct {
		Coverage           []string `json:"coverage"`
		PolicyModuleSHA256 string   `json:"policy_module_sha256"`
		PolicyEvaluated    int      `json:"policy_evaluated"`
		Summary            struct {
			PolicyViolations int `json:"policy_violations"`
			High             int `json:"high"`
		} `json:"summary"`
		Findings []struct {
			Subject          string   `json:"subject"`
			FindingTypes     []string `json:"finding_types"`
			Severity         string   `json:"severity"`
			PolicyViolations []struct {
				Rule, Severity, Reason string
			} `json:"policy_violations"`
			EvidenceRefs []string `json:"evidence_refs"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(body, &posture); err != nil {
		t.Fatal(err)
	}
	if !containsString(posture.Coverage, "customer_policy") || posture.PolicyModuleSHA256 == "" || posture.PolicyEvaluated < 1 || posture.Summary.PolicyViolations != 1 {
		t.Fatalf("posture evaluation evidence = coverage %v module %q evaluated %d summary %+v", posture.Coverage, posture.PolicyModuleSHA256, posture.PolicyEvaluated, posture.Summary)
	}
	var found bool
	for _, finding := range posture.Findings {
		if finding.Subject != "CN=vendor.example.test" {
			continue
		}
		found = true
		if !containsString(finding.FindingTypes, "customer_policy:vendor-ca-forbidden") || finding.Severity != "high" ||
			len(finding.PolicyViolations) != 1 || finding.PolicyViolations[0].Reason == "" ||
			!containsString(finding.EvidenceRefs, "policy:module:"+posture.PolicyModuleSHA256) {
			t.Fatalf("vendor finding = %+v", finding)
		}
	}
	if !found {
		t.Fatalf("the vendor leaf was not reported: %s", body)
	}
}
