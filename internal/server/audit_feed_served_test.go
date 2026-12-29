// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

const (
	auditFeedSplunkID   = "52525252-5252-4525-8525-525252525201"
	auditFeedSentinelID = "52525252-5252-4525-8525-525252525202"
)

// F9 requires a server-owned explanation of the exact collector instruction
// before the console can save it. Preview is deliberately POST-shaped because
// the proposed configuration is structured, but it is not a mutation: no event,
// projection, idempotency record, outbox intent, or collector call may occur.
func TestServedAuditFeedPreviewIsEffectFreeAndExactF9(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("audit_feed", []string{"https://splunk.example.test"}, "env:F9_SPLUNK_TOKEN"))
	token := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "f9-audit-operator", []string{
		string(authz.AuditRead), string(authz.AuditWrite),
	})

	beforeSequence, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	beforeFeeds, beforeOutbox, beforeIdempotency := auditFeedPreviewCountsF9(t, h)
	request := map[string]any{ // #nosec G101 -- token_ref is a non-secret environment locator (CWE-798).
		"name": "Production security lake", "provider": "splunk-hec",
		"endpoint_url": "https://splunk.example.test/services/collector/event",
		"token_ref":    "env:F9_SPLUNK_TOKEN", "interval_seconds": 300,
		"batch_size": 100, "enabled": true,
	}
	const feedID = "09090909-0909-4909-8909-090909090909"
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/audit/feeds/"+feedID+"/preview", token, "", request)
	if status != http.StatusOK {
		t.Fatalf("preview audit feed: status=%d body=%s", status, body)
	}
	var preview struct {
		Capability             string   `json:"capability"`
		Ready                  bool     `json:"ready"`
		EffectFree             bool     `json:"effect_free"`
		FeedID                 string   `json:"feed_id"`
		EndpointHost           string   `json:"endpoint_host"`
		RequestFingerprint     string   `json:"request_fingerprint"`
		RequiredPermission     string   `json:"required_permission"`
		Prerequisites          []string `json:"prerequisites"`
		PreviewWrites          []string `json:"preview_writes"`
		PreviewExternalEffects []string `json:"preview_external_effects"`
		ExecutionWrites        []string `json:"execution_writes"`
		ExecutionEffects       []string `json:"execution_external_effects"`
		VerificationSteps      []string `json:"verification_steps"`
		RecoverySteps          []string `json:"recovery_steps"`
		NormalizedRequest      struct {
			Name            string `json:"name"`
			Provider        string `json:"provider"`
			EndpointURL     string `json:"endpoint_url"`
			TokenRef        string `json:"token_ref"`
			IntervalSeconds int    `json:"interval_seconds"`
			BatchSize       int    `json:"batch_size"`
			Enabled         bool   `json:"enabled"`
		} `json:"normalized_request"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode audit feed preview: %v body=%s", err, body)
	}
	if preview.Capability != "audit_feed_configuration" || !preview.Ready || !preview.EffectFree ||
		preview.FeedID != feedID || preview.EndpointHost != "splunk.example.test" ||
		preview.RequestFingerprint == "" || preview.RequiredPermission != string(authz.AuditWrite) ||
		preview.NormalizedRequest.Name != "Production security lake" ||
		preview.NormalizedRequest.Provider != "splunk-hec" ||
		preview.NormalizedRequest.EndpointURL != "https://splunk.example.test/services/collector/event" ||
		preview.NormalizedRequest.TokenRef != "env:F9_SPLUNK_TOKEN" ||
		preview.NormalizedRequest.IntervalSeconds != 300 || preview.NormalizedRequest.BatchSize != 100 ||
		!preview.NormalizedRequest.Enabled {
		t.Fatalf("audit feed preview lost exact authority: %+v", preview)
	}
	if preview.PreviewWrites == nil || len(preview.PreviewWrites) != 0 ||
		preview.PreviewExternalEffects == nil || len(preview.PreviewExternalEffects) != 0 ||
		len(preview.Prerequisites) < 3 || len(preview.ExecutionWrites) < 2 ||
		len(preview.ExecutionEffects) < 1 || len(preview.VerificationSteps) < 2 ||
		len(preview.RecoverySteps) < 2 {
		t.Fatalf("audit feed preview does not explain execution/recovery boundaries: %+v", preview)
	}
	afterSequence, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	afterFeeds, afterOutbox, afterIdempotency := auditFeedPreviewCountsF9(t, h)
	if afterSequence != beforeSequence || afterFeeds != beforeFeeds || afterOutbox != beforeOutbox || afterIdempotency != beforeIdempotency {
		t.Fatalf("preview changed durable state: sequence %d->%d feeds %d->%d outbox %d->%d idempotency %d->%d",
			beforeSequence, afterSequence, beforeFeeds, afterFeeds, beforeOutbox, afterOutbox, beforeIdempotency, afterIdempotency)
	}
}

func auditFeedPreviewCountsF9(t *testing.T, h *servedHarness) (feeds, outbox, idempotency int) {
	t.Helper()
	if err := h.store.SystemPool().QueryRow(t.Context(), `
		SELECT
		  (SELECT count(*) FROM audit_feed_destinations WHERE tenant_id = $1),
		  (SELECT count(*) FROM outbox WHERE tenant_id = $1),
		  (SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1)
	`, h.tenant).Scan(&feeds, &outbox, &idempotency); err != nil {
		t.Fatalf("count audit feed preview state: %v", err)
	}
	return feeds, outbox, idempotency
}

// AUD-52 acceptance is a delivery journey, not another export-format test. The
// API records standing tenant instructions, the scheduler records exact bounded
// work before any network call, the outbox owns retries, and only a collector
// acknowledgment becomes green evidence.
func TestServedAuditFeedsDeliverSplunkAndSentinelWithRetryAUD52(t *testing.T) {
	collector := newAuditFeedCollectorAUD52(t)
	t.Setenv("TRSTCTL_AUD52_SPLUNK_TOKEN", "aud52-splunk-token")
	t.Setenv("TRSTCTL_AUD52_SENTINEL_TOKEN", "aud52-sentinel-token")

	feedExportKey, err := jose.GenerateRSASigningKey("aud52-export")
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("audit_feed", []string{collector.URL("/")},
		"env:TRSTCTL_AUD52_SPLUNK_TOKEN",
		"env:TRSTCTL_AUD52_SENTINEL_TOKEN",
	), func(d *Deps) { d.AuditSigningKey = feedExportKey })
	token := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "aud52-operator", []string{
		string(authz.AuditRead), string(authz.AuditWrite), string(authz.OwnersWrite), string(authz.PrivateEgress),
	})
	status, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/audit/feeds/52525252-5252-4525-8525-525252525200", token, "aud52-reject-url-credentials", map[string]any{ // #nosec G101 -- the credential-bearing URL is a negative fixture that production must reject (CWE-798).
		"name": "must not persist", "provider": "splunk-hec",
		"endpoint_url": "https://collector-user:do-not-persist@collector.example.test/events",
		"token_ref":    "env:TRSTCTL_AUD52_SPLUNK_TOKEN", "interval_seconds": 300,
		"batch_size": 100, "enabled": true,
	})
	if status != http.StatusBadRequest || eventCount(t, h.log, h.tenant, projections.EventAuditFeedDestinationConfigured) != 0 {
		t.Fatalf("credential-bearing endpoint was not rejected before immutable evidence: status=%d body=%s", status, body)
	}

	status, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners", token, "aud52-seed-owner", map[string]any{
		"kind": "team", "name": "Audit Feed Team", "email": "audit-feed@example.test",
	})
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("seed audit record: status=%d body=%s", status, body)
	}

	privateCIDR := serviceNowSinkCIDR(t, collector.URL("/"))
	putAuditFeedAUD52(t, h, token, auditFeedSplunkID, map[string]any{ // #nosec G101 -- token_ref is a non-secret environment locator (CWE-798).
		"name": "Splunk security lake", "provider": "splunk-hec",
		"endpoint_url":     collector.URL("/services/collector/event"),
		"token_ref":        "env:TRSTCTL_AUD52_SPLUNK_TOKEN",
		"interval_seconds": 300, "batch_size": 100, "enabled": true,
		"allow_private_endpoint": true, "private_egress_cidrs": []string{privateCIDR},
	})
	putAuditFeedAUD52(t, h, token, auditFeedSentinelID, map[string]any{ // #nosec G101 -- token_ref is a non-secret environment locator (CWE-798).
		"name": "Sentinel audit table", "provider": "sentinel",
		"endpoint_url":     collector.URL("/dataCollectionRules/dcr-aud52/streams/Custom-trstctl"),
		"token_ref":        "env:TRSTCTL_AUD52_SENTINEL_TOKEN",
		"interval_seconds": 300, "batch_size": 100, "enabled": true,
		"allow_private_endpoint": true, "private_egress_cidrs": []string{privateCIDR},
	})
	if got := collector.Count(); got != 0 {
		t.Fatalf("configuration performed %d inline external calls; want zero", got)
	}

	queued, err := h.srv.RunAuditFeedSchedulerOnce(t.Context())
	if err != nil || queued != 2 {
		t.Fatalf("queue due audit feeds: queued=%d err=%v", queued, err)
	}
	if got := collector.Count(); got != 0 {
		t.Fatalf("scheduler performed %d inline external calls; want zero", got)
	}
	for _, destination := range []string{orchestrator.DestinationAuditFeedSplunk, orchestrator.DestinationAuditFeedSentinel} {
		var count int
		if err := h.store.SystemPool().QueryRow(t.Context(),
			`SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2`,
			h.tenant, destination).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s outbox count=%d err=%v; want one exact batch", destination, count, err)
		}
	}
	var sentinelPayloadBefore []byte
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`DELETE FROM outbox
		  WHERE tenant_id = $1 AND destination = $2
		  RETURNING payload`, h.tenant, orchestrator.DestinationAuditFeedSentinel).Scan(&sentinelPayloadBefore); err != nil {
		t.Fatalf("simulate lost Sentinel outbox transaction: %v", err)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE outbox_reconciliation_checkpoint SET reconciled_seq = 0, updated_at = now() WHERE id = 1`); err != nil {
		t.Fatalf("rewind boot reconciliation cursor: %v", err)
	}
	healed, err := h.srv.orch.ReconcileOutbox(t.Context(), h.log)
	if err != nil || healed != 1 {
		t.Fatalf("boot reconciliation: healed=%d err=%v, want one exact missing batch", healed, err)
	}
	var sentinelPayloadAfter []byte
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = $2`,
		h.tenant, orchestrator.DestinationAuditFeedSentinel).Scan(&sentinelPayloadAfter); err != nil {
		t.Fatalf("load reconciled Sentinel payload: %v", err)
	}
	if !bytes.Equal(sentinelPayloadBefore, sentinelPayloadAfter) {
		t.Fatal("boot reconciliation changed the immutable Sentinel batch payload")
	}

	// Splunk refuses the first attempt while Sentinel accepts. That failed call
	// must remain retryable and visible; it is not permission to advance the
	// Splunk cursor or label its batch delivered.
	processed, err := h.srv.outbox.Dispatch(t.Context(), h.srv.obHandler)
	if err != nil || processed != 2 {
		t.Fatalf("first dispatch: processed=%d err=%v", processed, err)
	}
	feeds := getAuditFeedsAUD52(t, h, token)
	assertAuditFeedStatusAUD52(t, feeds, auditFeedSplunkID, "retrying", 0)
	assertAuditFeedStatusAUD52(t, feeds, auditFeedSentinelID, "delivered", 1)

	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE outbox SET next_attempt_at = now() - interval '1 second'
		  WHERE tenant_id = $1 AND destination = $2 AND status = 'pending'`,
		h.tenant, orchestrator.DestinationAuditFeedSplunk); err != nil {
		t.Fatalf("make Splunk retry due: %v", err)
	}
	processed, err = h.srv.outbox.Dispatch(t.Context(), h.srv.obHandler)
	if err != nil || processed != 1 {
		t.Fatalf("retry dispatch: processed=%d err=%v", processed, err)
	}
	feeds = getAuditFeedsAUD52(t, h, token)
	assertAuditFeedStatusAUD52(t, feeds, auditFeedSplunkID, "delivered", 1)
	assertAuditFeedStatusAUD52(t, feeds, auditFeedSentinelID, "delivered", 1)

	splunk := collector.Last("/services/collector/event")
	if splunk.Authorization != "Splunk aud52-splunk-token" || splunk.IdempotencyKey == "" || splunk.ContentType != "application/json" {
		t.Fatalf("bad Splunk delivery headers: %+v", splunk)
	}
	if !bytes.Contains(splunk.Body, []byte(`"sourcetype":"trstctl:audit"`)) ||
		!bytes.Contains(splunk.Body, []byte(`"type":"owner.created"`)) {
		t.Fatalf("Splunk did not receive production audit mapping: %s", splunk.Body)
	}
	sentinel := collector.Last("/dataCollectionRules/dcr-aud52/streams/Custom-trstctl")
	if sentinel.Authorization != "Bearer aud52-sentinel-token" || sentinel.IdempotencyKey == "" || sentinel.ContentType != "application/json" {
		t.Fatalf("bad Sentinel delivery headers: %+v", sentinel)
	}
	var sentinelRows []map[string]any
	if err := json.Unmarshal(sentinel.Body, &sentinelRows); err != nil || len(sentinelRows) == 0 {
		t.Fatalf("Sentinel body is not a non-empty JSON array: rows=%d err=%v body=%s", len(sentinelRows), err, sentinel.Body)
	}
	if sentinelRows[0]["TimeGenerated"] == nil || sentinelRows[0]["EventType"] == nil || sentinelRows[0]["BatchId"] == nil {
		t.Fatalf("Sentinel rows do not use the production mapping: %+v", sentinelRows[0])
	}
	if !h.hasEvent(t, projections.EventAuditFeedBatchQueued) || !h.hasEvent(t, projections.EventAuditFeedBatchDelivered) {
		t.Fatal("missing immutable audit-feed queue or delivery receipt evidence")
	}

	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE audit_feed_destinations SET next_run_at = now() - interval '1 second'
		  WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatalf("make empty schedules due: %v", err)
	}
	queued, err = h.srv.RunAuditFeedSchedulerOnce(t.Context())
	if err != nil || queued != 0 {
		t.Fatalf("empty schedule produced a batch: queued=%d err=%v", queued, err)
	}
	if !h.hasEvent(t, projections.EventAuditFeedScheduleChecked) {
		t.Fatal("empty schedule did not advance through immutable check evidence")
	}
	// C0543: the check names the feed's configuration event, in its payload and
	// in its identity, by the tenant's keyed reference and not by the stream
	// sequence every tenant's events share.
	configSequences := map[uint64]bool{}
	var checks []events.Event
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		switch {
		case e.TenantID != h.tenant:
		case e.Type == projections.EventAuditFeedDestinationConfigured:
			configSequences[e.Sequence] = true
		case e.Type == projections.EventAuditFeedScheduleChecked:
			checks = append(checks, e)
		}
		return nil
	}); err != nil || len(checks) == 0 || len(configSequences) == 0 {
		t.Fatalf("replay audit feed events: %d checks, %d configurations, %v", len(checks), len(configSequences), err)
	}
	for _, check := range checks {
		var wire struct {
			ConfigEventSequence uint64 `json:"config_event_sequence"`
		}
		if err := json.Unmarshal(check.Data, &wire); err != nil {
			t.Fatal(err)
		}
		raw, ok := projections.SequenceAt(h.tenant, check.Type, check.SchemaVersion, wire.ConfigEventSequence)
		if check.SchemaVersion != projections.AuditFeedScheduleCheckedRefSchemaVersion || !ok || !configSequences[raw] ||
			configSequences[wire.ConfigEventSequence] || strings.Contains(check.ID, ":"+strconv.FormatUint(raw, 10)+":") {
			t.Fatalf("check v%d carries config_event_sequence %d (raw %d, resolves %t) in event %s: want a reference to one of %v",
				check.SchemaVersion, wire.ConfigEventSequence, raw, ok, check.ID, configSequences)
		}
	}
	queued, err = h.srv.RunAuditFeedSchedulerOnce(t.Context())
	if err != nil || queued != 0 {
		t.Fatalf("schedule hot-looped after empty check: queued=%d err=%v", queued, err)
	}
	if got := collector.CountPath("/services/collector/event"); got != 2 {
		t.Fatalf("Splunk attempts=%d, want one refusal plus one exact retry", got)
	}

	status, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners", token, "aud52-terminal-seed", map[string]any{
		"kind": "team", "name": "Audit Feed Terminal Failure Team", "email": "audit-feed-terminal@example.test",
	})
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("seed terminal audit record: status=%d body=%s", status, body)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE audit_feed_destinations SET next_run_at = now() - interval '1 second'
		  WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatalf("make terminal schedules due: %v", err)
	}
	queued, err = h.srv.RunAuditFeedSchedulerOnce(t.Context())
	if err != nil || queued != 2 {
		t.Fatalf("queue terminal audit batches: queued=%d err=%v", queued, err)
	}
	const sentinelPath = "/dataCollectionRules/dcr-aud52/streams/Custom-trstctl"
	collector.SetSentinelFailure(true)
	terminalWorker := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	processed, err = terminalWorker.DispatchScoped(t.Context(), h.srv.obHandler, orchestrator.DestinationScope{
		IncludePrefixes: []string{orchestrator.DestinationAuditFeedSentinel},
	})
	if err != nil || processed != 1 {
		t.Fatalf("terminal Sentinel dispatch: processed=%d err=%v", processed, err)
	}
	feeds = getAuditFeedsAUD52(t, h, token)
	assertAuditFeedFailureAUD52(t, feeds, auditFeedSentinelID, "collector_http_error")
	if !h.hasEvent(t, projections.EventAuditFeedBatchFailed) {
		t.Fatal("retry exhaustion did not append immutable audit-feed failure evidence")
	}
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("cold rebuild audit-feed projections from immutable history: %v", err)
	}
	feeds = getAuditFeedsAUD52(t, h, token)
	assertAuditFeedFailureAUD52(t, feeds, auditFeedSentinelID, "collector_http_error")
	var retainedErrors string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT COALESCE(string_agg(last_error, ' '), '') FROM outbox
		  WHERE tenant_id = $1 AND destination = $2`,
		h.tenant, orchestrator.DestinationAuditFeedSentinel).Scan(&retainedErrors); err != nil {
		t.Fatalf("read retained Sentinel errors: %v", err)
	}
	if bytes.Contains([]byte(retainedErrors), []byte("collector-secret-echo-must-not-persist")) {
		t.Fatalf("collector response body leaked into durable error posture: %q", retainedErrors)
	}

	// A failed feed goes on trying: after its pause it sends the same records as a new delivery.
	var failures int
	var pause float64
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT consecutive_failures, extract(epoch FROM next_run_at - last_attempt_at) FROM audit_feed_destinations
		  WHERE tenant_id = $1 AND id = $2`, h.tenant, auditFeedSentinelID).Scan(&failures, &pause); err != nil || failures != 1 || pause != 300 {
		t.Fatalf("after one failure: %d failures, a pause of %v s: %v", failures, pause, err)
	}
	beforeRetry := collector.CountPath(sentinelPath)
	retryDue := func() {
		t.Helper()
		if _, err := h.store.SystemPool().Exec(t.Context(),
			`UPDATE audit_feed_destinations SET next_run_at = now() - interval '1 second' WHERE tenant_id = $1 AND id = $2`,
			h.tenant, auditFeedSentinelID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.RunAuditFeedSchedulerOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := terminalWorker.DispatchScoped(t.Context(), h.srv.obHandler, orchestrator.DestinationScope{
			IncludePrefixes: []string{orchestrator.DestinationAuditFeedSentinel},
		}); err != nil {
			t.Fatal(err)
		}
	}
	retryDue()
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT consecutive_failures, extract(epoch FROM next_run_at - last_attempt_at) FROM audit_feed_destinations
		  WHERE tenant_id = $1 AND id = $2`, h.tenant, auditFeedSentinelID).Scan(&failures, &pause); err != nil || failures != 2 || pause != 600 {
		t.Fatalf("after two failures: %d failures, a pause of %v s: %v", failures, pause, err)
	}
	collector.SetSentinelFailure(false)
	refused := collector.CountPath(sentinelPath)
	retryDue()
	assertAuditFeedStatusAUD52(t, getAuditFeedsAUD52(t, h, token), auditFeedSentinelID, "delivered", 2)
	if collector.CountPath(sentinelPath) != refused+1 || refused != beforeRetry+1 {
		t.Fatalf("attempts: %d, %d, %d", beforeRetry, refused, collector.CountPath(sentinelPath))
	}

	// What arrived carries the hashes of the signed export, and the batches are chained: the
	// command that compares the two finds nothing, and finds a record that was changed.
	var accepted [][]byte
	sent := collector.Bodies(sentinelPath)
	// The attempt before the terminal one succeeded; the two after it were refused.
	accepted = append(append(accepted, sent[:beforeRetry-1]...), sent[len(sent)-1])
	dir := t.TempDir()
	received, export, keys := filepath.Join(dir, "siem.log"), filepath.Join(dir, "export.json"), filepath.Join(dir, "jwks.json")
	for path, url := range map[string]string{export: "/api/v1/audit/export", keys: "/api/v1/audit/verification-keys"} {
		status, body := doBearer(t, h.ts, http.MethodGet, url, token, "", nil)
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", url, status, body)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	compare := func(copied []byte) (int, string) {
		t.Helper()
		if err := os.WriteFile(received, copied, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), []string{"audit", "feeds", "compare", "--received", received, "--export", export, "--audit-jwks", keys},
			cli.Env{}, strings.NewReader(""), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	whole := bytes.Join(accepted, []byte("\n"))
	if code, out := compare(whole); code != 0 {
		t.Fatalf("compare of everything received = %d:\n%s\n%s", code, out, whole)
	}
	if code, out := compare(bytes.Replace(whole, []byte("Audit Feed Team"), []byte("Audit Feed Tean"), 1)); code != 1 || !strings.Contains(out, "changed: record") {
		t.Fatalf("compare of a changed copy = %d:\n%s", code, out)
	}
	if code, out := compare(bytes.Join(accepted[1:], []byte("\n"))); code != 1 || !strings.Contains(out, "missing: record") {
		t.Fatalf("compare without the first batch = %d:\n%s", code, out)
	}
	if code, out := compare(append(append([]byte(nil), whole...), accepted[0]...)); code != 1 || !strings.Contains(out, "doubled: record") {
		t.Fatalf("compare with a batch twice = %d:\n%s", code, out)
	}

	tenantB := "52525252-5252-4525-8525-525252525299"
	if _, err := h.store.SystemPool().Exec(t.Context(),
		`INSERT INTO tenants (tenant_id, name) VALUES ($1, 'AUD-52 neighbor')`, tenantB); err != nil {
		t.Fatalf("register neighbor tenant: %v", err)
	}
	neighborToken := seedServedAPIToken(t, t.Context(), h.store, tenantB, "aud52-neighbor", []string{string(authz.AuditRead)})
	status, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/feeds", neighborToken, "", nil)
	if status != http.StatusOK {
		t.Fatalf("neighbor list: status=%d body=%s", status, body)
	}
	var neighbor auditFeedListAUD52
	if err := json.Unmarshal(body, &neighbor); err != nil || len(neighbor.Items) != 0 {
		t.Fatalf("neighbor saw another tenant's audit feeds: items=%+v err=%v", neighbor.Items, err)
	}
}

func putAuditFeedAUD52(t *testing.T, h *servedHarness, token, id string, body map[string]any) {
	t.Helper()
	status, response := doBearer(t, h.ts, http.MethodPut, "/api/v1/audit/feeds/"+id, token, "aud52-config-"+id, body)
	if status != http.StatusOK {
		t.Fatalf("configure audit feed %s: status=%d body=%s", id, status, response)
	}
}

type auditFeedListAUD52 struct {
	Items []struct {
		ID                    string `json:"id"`
		Status                string `json:"status"`
		LastDeliveredSequence uint64 `json:"last_delivered_sequence"`
		LagRecords            int    `json:"lag_records"`
		LastErrorCode         string `json:"last_error_code"`
	} `json:"items"`
}

func assertAuditFeedFailureAUD52(t *testing.T, list auditFeedListAUD52, id, errorCode string) {
	t.Helper()
	for _, item := range list.Items {
		if item.ID != id {
			continue
		}
		if item.Status != "failed" || item.LagRecords < 1 || item.LastErrorCode != errorCode {
			t.Fatalf("feed %s terminal posture = status %q lag %d error %q", id, item.Status, item.LagRecords, item.LastErrorCode)
		}
		return
	}
	t.Fatalf("feed %s absent from list: %+v", id, list.Items)
}

func getAuditFeedsAUD52(t *testing.T, h *servedHarness, token string) auditFeedListAUD52 {
	t.Helper()
	status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/feeds", token, "", nil)
	if status != http.StatusOK {
		t.Fatalf("list audit feeds: status=%d body=%s", status, body)
	}
	var out auditFeedListAUD52
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode audit feeds: %v body=%s", err, body)
	}
	return out
}

func assertAuditFeedStatusAUD52(t *testing.T, list auditFeedListAUD52, id, status string, minSequence uint64) {
	t.Helper()
	for _, item := range list.Items {
		if item.ID != id {
			continue
		}
		if item.Status != status || item.LastDeliveredSequence < minSequence {
			t.Fatalf("feed %s = status %q sequence %d, want %q sequence >= %d", id, item.Status, item.LastDeliveredSequence, status, minSequence)
		}
		return
	}
	t.Fatalf("feed %s absent from list: %+v", id, list.Items)
}

type auditFeedCollectorRecordAUD52 struct {
	Path           string
	Authorization  string
	IdempotencyKey string
	ContentType    string
	Body           []byte
}

type auditFeedCollectorAUD52 struct {
	server       *httptest.Server
	mu           sync.Mutex
	records      []auditFeedCollectorRecordAUD52
	splunkFailed bool
	sentinelFail bool
}

func newAuditFeedCollectorAUD52(t *testing.T) *auditFeedCollectorAUD52 {
	t.Helper()
	c := &auditFeedCollectorAUD52{}
	c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { _ = r.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		rec := auditFeedCollectorRecordAUD52{
			Path: r.URL.Path, Authorization: r.Header.Get("Authorization"),
			IdempotencyKey: r.Header.Get("X-Trstctl-Idempotency-Key"),
			ContentType:    r.Header.Get("Content-Type"), Body: append([]byte(nil), raw...),
		}
		c.mu.Lock()
		c.records = append(c.records, rec)
		if r.URL.Path == "/services/collector/event" && !c.splunkFailed {
			c.splunkFailed = true
			c.mu.Unlock()
			http.Error(w, "collector temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if strings.Contains(r.URL.Path, "/dataCollectionRules/") && c.sentinelFail {
			c.mu.Unlock()
			http.Error(w, "collector-secret-echo-must-not-persist", http.StatusServiceUnavailable)
			return
		}
		c.mu.Unlock()
		w.Header().Set("X-Collector-Request-ID", "collector-aud52")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(c.server.Close)
	return c
}

func (c *auditFeedCollectorAUD52) URL(path string) string { return c.server.URL + path }

func (c *auditFeedCollectorAUD52) SetSentinelFailure(fail bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sentinelFail = fail
}

func (c *auditFeedCollectorAUD52) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.records)
}

func (c *auditFeedCollectorAUD52) CountPath(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, record := range c.records {
		if record.Path == path {
			n++
		}
	}
	return n
}

func (c *auditFeedCollectorAUD52) Bodies(path string) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]byte
	for _, record := range c.records {
		if record.Path == path {
			out = append(out, record.Body)
		}
	}
	return out
}

func (c *auditFeedCollectorAUD52) Last(path string) auditFeedCollectorRecordAUD52 {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.records) - 1; i >= 0; i-- {
		if c.records[i].Path == path {
			return c.records[i]
		}
	}
	return auditFeedCollectorRecordAUD52{}
}

// Keep a direct reference to the retry timing contract in this served test: an
// outbox error is durable posture, never a scheduler sleep or an inline retry.
