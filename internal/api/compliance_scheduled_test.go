// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/store"
)

type scheduledReportTestSigner struct{ signer crypto.DigestSigner }

func (scheduledReportTestSigner) ExportEvidencePack(_ context.Context, _ string, framework api.ComplianceFramework) (api.ComplianceEvidencePack, error) {
	return api.ComplianceEvidencePack{
		Format: api.ComplianceEvidencePackFormat, Framework: string(framework),
		SignedExport: json.RawMessage(`{"manifest":{"control":"evidenced"},"signature":"AQ=="}`),
		PublicKeyDER: []byte{1},
	}, nil
}

func (s scheduledReportTestSigner) SignScheduledManifest(_ context.Context, manifest json.RawMessage) (json.RawMessage, error) {
	signature, err := crypto.SignMessage(s.signer, manifest)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    []byte          `json:"signature"`
		PublicKeyDER []byte          `json:"public_key_der"`
	}{Manifest: manifest, Signature: signature, PublicKeyDER: s.signer.Public().DER})
}

func (s scheduledReportTestSigner) ScheduledVerificationKeyDER() []byte {
	return s.signer.Public().DER
}

func TestScheduledReportProducerBindsAllAdvertisedTypesToTenantRunAndDue(t *testing.T) {
	if testing.Short() {
		t.Skip("scheduled-report producer uses real PostgreSQL and embedded NATS")
	}
	ctx := context.Background()
	dsn, stopPG := startMachineSessionPostgres(t)
	t.Cleanup(stopPG)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const tenantID = "11111111-1111-1111-1111-111111111111"
	const otherTenantID = "22222222-2222-2222-2222-222222222222"
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, _ := source.Open(t)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	for _, tenant := range []string{tenantID, otherTenantID} {
		if err := orch.RegisterTenant(ctx, tenant, "Compliance customer", "register"); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := policy.New(policy.Config{Log: log})
	if err != nil {
		t.Fatal(err)
	}
	// Registration is outside this one-hour report window. Both tenants make
	// real decisions inside the window, so only the intended one may appear.
	due := time.Now().UTC().Add(time.Hour)
	if _, err := engine.Evaluate(ctx, policy.Input{TenantID: tenantID, Action: policy.ActionRevoke}); err != nil {
		t.Fatal(err)
	}
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	decision, found, err := log.EventAtSequence(ctx, head)
	if err != nil || !found || decision.TenantID != tenantID || decision.Type != "policy.decision" {
		t.Fatalf("missing policy decision at %d: found=%t err=%v", head, found, err)
	}
	if _, err := engine.Evaluate(ctx, policy.Input{TenantID: otherTenantID, Action: policy.ActionRevoke}); err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	a := api.New(st, nil, nil, api.WithComplianceEvidence(scheduledReportTestSigner{signer: signer}), api.WithEventLog(log))
	for _, reportType := range []string{"framework_evidence_pack", "inventory_snapshot", "cbom_posture", "audit_summary", "nhi_compliance_mapping"} {
		schedule := store.ComplianceReportSchedule{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: tenantID,
			Framework: "soc2", ReportType: reportType, Enabled: true,
			IntervalSeconds: 3600, Delivery: "audit_export", NextRunAt: due,
		}
		const runID = "44444444-4444-4444-8444-444444444444"
		wire, err := a.BuildScheduledComplianceArtifact(ctx, tenantID, schedule, runID, due.Add(time.Minute))
		if err != nil {
			t.Fatalf("%s: %v", reportType, err)
		}
		run := store.ComplianceReportRun{
			ID: runID, TenantID: tenantID, ScheduleID: schedule.ID, DueAt: due,
			Framework: schedule.Framework, ReportType: reportType,
		}
		if err := a.VerifyScheduledComplianceArtifact(wire, run); err != nil {
			t.Fatalf("%s: signed artifact verification: %v", reportType, err)
		}
		tampered := bytes.Replace(wire, []byte(reportType), []byte("wrong_report_type"), 1)
		if err := a.VerifyScheduledComplianceArtifact(tampered, run); err == nil {
			t.Fatalf("%s: tampered report type verified", reportType)
		}
		var envelope struct {
			Manifest api.ScheduledComplianceManifest `json:"manifest"`
		}
		if err := json.Unmarshal(wire, &envelope); err != nil {
			t.Fatal(err)
		}
		manifest := envelope.Manifest
		if manifest.Format != api.ScheduledComplianceReportFormat || manifest.TenantID != tenantID ||
			manifest.ScheduleID != schedule.ID || manifest.RunID != runID || !manifest.DueAt.Equal(due) ||
			manifest.Framework != "soc2" || manifest.ReportType != reportType || len(manifest.Payload) == 0 {
			t.Fatalf("%s manifest binding = %+v", reportType, manifest)
		}
		if reportType == "audit_summary" {
			var summary struct {
				RecordCount        int    `json:"record_count"`
				FirstEventID       string `json:"first_event_id"`
				SourceHeadSequence uint64 `json:"source_head_sequence"`
			}
			if err := json.Unmarshal(manifest.Payload, &summary); err != nil || summary.RecordCount != 1 ||
				summary.FirstEventID != decision.ID || summary.SourceHeadSequence != 2 {
				t.Fatalf("audit summary = %s, %v", manifest.Payload, err)
			}
		}
		if _, err := a.BuildScheduledComplianceArtifact(ctx, otherTenantID, schedule, runID, due.Add(time.Minute)); err == nil {
			t.Fatalf("%s accepted a cross-tenant schedule", reportType)
		}
	}
}
