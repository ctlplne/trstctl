// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// Report schedules, legal holds and the report retention that exist keep
// working after the license ends; a new schedule is refused. With no license
// the licensed workers are not attached at all.
func TestServedReportsSurviveALapsedLicense(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const tenant = "11111111-1111-4111-8111-111111111111"
	st := evaluationBrokerDB.Open(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	if err := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st)).RegisterTenant(ctx, tenant, "Lapsed", "register-lapsed"); err != nil {
		t.Fatal(err)
	}
	due := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	schedules := []string{"c1a50000-0000-4000-8000-000000000001", "c1a50000-0000-4000-8000-000000000002"}
	for i, id := range schedules {
		// The schedules were made while the license was current.
		event, err := log.Append(ctx, events.Event{TenantID: tenant, Type: projections.EventComplianceReportScheduleUpserted,
			Time: due.Add(-time.Hour), SchemaVersion: 1,
			Data: []byte(`{"id":"` + id + `","framework":"soc2","name":"hourly ` + string(rune('a'+i)) + `","report_type":"audit_summary","interval_seconds":3600,"enabled":true,"delivery":"audit_export"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := projections.New(st).Apply(ctx, event); err != nil {
			t.Fatal(err)
		}
	}

	unlicensed := server.Deps{}
	if err := attachEE(ctx, &config.Config{}, slog.Default(), license.Community(), &unlicensed); err != nil || unlicensed.AuditComplianceFactory != nil {
		t.Fatalf("no license attached the audit compliance: %v", err)
	}

	auditKey, err := jose.GenerateRSASigningKey("lapsed-report-audit")
	if err != nil {
		t.Fatal(err)
	}
	reportKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reportKey.Destroy)
	archive := filepath.Join(t.TempDir(), "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	lapsed := signedLocalLicense(t, license.TierEnterprise, time.Now().Add(-60*24*time.Hour))
	deps := server.Deps{Store: st, Log: log, AuditSigningKey: auditKey, ComplianceSigner: reportKey,
		AuditArchiveDir: archive, ComplianceReportRetention: time.Nanosecond}
	if err := attachEE(ctx, &config.Config{}, slog.Default(), lapsed, &deps); err != nil {
		t.Fatalf("attach with a lapsed license: %v", err)
	}
	srv, err := server.Build(ctx, deps)
	if err != nil {
		t.Fatalf("start with a lapsed license: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if n, err := srv.RunComplianceReportsOnce(ctx); err != nil || n != 2 {
		t.Fatalf("due schedules after the license ended = %d, %v; want both run", n, err)
	}
	runs := make([]store.ComplianceReportRun, len(schedules))
	for i, id := range schedules {
		runs[i], err = st.GetComplianceReportRunByDue(ctx, tenant, id, due)
		if err != nil || runs[i].Status != "completed" {
			t.Fatalf("run = %+v, %v", runs[i], err)
		}
	}

	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(ctx, store.APITokenRecord{TenantID: tenant, TokenHash: hash, Subject: "auditor", MintedBy: "auditor",
		Scopes: []string{"audit:read", "audit:write"}}); err != nil {
		t.Fatal(err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	call := func(method, path, key, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(data)
	}
	if status, body := call(http.MethodPost, "/api/v1/compliance/report-runs/"+runs[0].ID+"/legal-hold", "hold", `{"reason":"litigation"}`); status != http.StatusOK {
		t.Fatalf("legal hold after the license ended = %d %s", status, body)
	}
	if status, body := call(http.MethodPost, "/api/v1/compliance/report-schedules", "create",
		`{"framework":"soc2","name":"new","report_type":"audit_summary","interval_seconds":3600}`); status != http.StatusForbidden || !strings.Contains(body, "license") {
		t.Fatalf("new schedule after the license ended = %d %s", status, body)
	}
	if status, body := call(http.MethodPost, "/api/v1/compliance/report-schedules/"+schedules[1]+"/pause", "pause", ""); status != http.StatusOK {
		t.Fatalf("pause after the license ended = %d %s", status, body)
	}

	// The retention goes on: the unheld report goes, the held one stays.
	if _, err := srv.RunComplianceReportsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	drain, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := srv.Drain(drain); err != nil {
		t.Fatal(err)
	}
	for i, wantGone := range []bool{false, true} {
		run, err := st.GetComplianceReportRun(ctx, tenant, runs[i].ID)
		if err != nil || (run.Retention.ArtifactExpiredAt != nil) != wantGone {
			t.Fatalf("run %d retention = %+v, %v; want removed %t", i, run.Retention, err, wantGone)
		}
	}
}
