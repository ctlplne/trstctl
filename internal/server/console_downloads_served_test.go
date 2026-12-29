// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// consoleEvidenceSigner signs evidence packs as the governance service does: over the exact
// manifest bytes inside signed_export.
type consoleEvidenceSigner struct {
	*reportWorkerSigner
}

func (s consoleEvidenceSigner) ExportEvidencePack(ctx context.Context, tenantID string, framework api.ComplianceFramework) (api.ComplianceEvidencePack, error) {
	pack := api.ComplianceEvidencePack{Format: api.ComplianceEvidencePackFormat, Framework: string(framework),
		PublicKeyDER: s.key.Public().DER,
		Custody:      custody.CertificateSummary{UnrecordedCertificates: []custody.UnrecordedCertificate{}},
		ADCS:         api.ADCSComplianceEvidence{Observations: []api.ADCSComplianceObservation{}, Drift: []api.ADCSComplianceDrift{}}}
	manifest, err := json.Marshal(map[string]any{
		"tenant_id": tenantID, "framework": framework, "generated_at": time.Now().UTC(),
		"controls": []map[string]any{{"id": "CC6.1", "title": "Access <reviewed> & approved", "status": "gap"}},
		"custody":  pack.Custody, "adcs": pack.ADCS, "crypto_readiness": pack.CryptoReadiness,
	})
	if err != nil {
		return api.ComplianceEvidencePack{}, err
	}
	signature, err := crypto.SignMessage(s.key, manifest)
	if err != nil {
		return api.ComplianceEvidencePack{}, err
	}
	pack.SignedExport, err = json.Marshal(map[string]any{"manifest": json.RawMessage(manifest), "signature": signature})
	return pack, err
}

// Every signed file that the console saves verifies with the command line, offline. The console
// code runs against this server, so a second rendering of a signed answer fails here.
func TestConsoleDownloadsVerifyOffline(t *testing.T) {
	const web = "../../web"
	missing := ""
	node, err := exec.LookPath("node")
	if err != nil {
		missing = "node is not on PATH"
	} else if _, err := os.Stat(filepath.Join(web, "node_modules", "vitest", "vitest.mjs")); err != nil {
		missing = "the console's packages are not installed in web/node_modules"
	}
	if missing != "" {
		if os.Getenv("TRSTCTL_REQUIRE_CONSOLE_DOWNLOADS") != "" {
			t.Fatal(missing)
		}
		t.Skip(missing)
	}

	evidenceKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(evidenceKey.Destroy)
	auditKey, err := jose.GenerateRSASigningKey("console-downloads")
	if err != nil {
		t.Fatal(err)
	}
	signer := consoleEvidenceSigner{reportWorkerSigner: &reportWorkerSigner{key: evidenceKey}}
	archive := t.TempDir()
	// #nosec G302 -- owner execute is required to traverse this private test directory.
	if err := os.Chmod(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AuditSigningKey = auditKey
		d.AuditArchiveDir = archive
		d.APIOptions = append(d.APIOptions, api.WithComplianceEvidence(signer))
	})
	ctx := t.Context()
	token := seedScopedTokenSubject(t, h.store, h.tenant, "download-lead",
		"audit:read", "audit:write", "access:read", "access:write", "risk:read", "certs:read", "certs:issue",
		"owners:read", "owners:write", "identities:read", "identities:write", "discovery:read", "graph:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "download-reviewer", "access:read", "access:write")
	must := func(method, path, who, key string, body any, want int, into any) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, who, key, body)
		if status != want {
			t.Fatalf("%s %s: %d %s", method, path, status, raw)
		}
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatalf("%s %s: %v %s", method, path, err, raw)
			}
		}
	}

	var owner, identity struct {
		ID string `json:"id"`
	}
	must(http.MethodPost, "/api/v1/owners", token, "dl-owner", map[string]any{"kind": "workload", "name": "download-owner"}, http.StatusCreated, &owner)
	const name = "downloads.served.test"
	must(http.MethodPost, "/api/v1/identities", token, "dl-identity", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner.ID}, http.StatusCreated, &identity)
	must(http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", token, "dl-issue", map[string]any{"to": "issued", "reason": "download fixture"}, http.StatusOK, nil)
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	certificates, err := h.store.ListActiveIssuedCertificatesForIdentity(ctx, h.tenant, owner.ID, name)
	if err != nil || len(certificates) != 1 {
		t.Fatalf("issued certificates = %d, %v", len(certificates), err)
	}

	var campaign q1Campaign
	must(http.MethodPost, "/api/v1/access/reviews", token, "dl-campaign", map[string]any{
		"name": "quarter", "reviewer_subject": "download-reviewer",
		"items": []map[string]any{{"item_id": "5b0bcf7e-1d76-4f1c-9b0f-97a0c35e6f62", "nhi_id": "spiffe://prod/payments/api",
			"nhi_kind": "workload", "resource": "payments <ledger> & audit", "entitlement": "read"}},
	}, http.StatusCreated, &campaign)
	must(http.MethodPost, "/api/v1/access/reviews/"+campaign.ID+"/items/"+campaign.Items[0].ItemID+"/decision", reviewer, "dl-decide",
		map[string]any{"decision": "certified", "reason": "still needed"}, http.StatusOK, nil)

	const scheduleID = "5b0bcf7e-1d76-4f1c-9b0f-97a0c35e6f63"
	due := time.Now().UTC().Add(-time.Hour)
	seed, err := h.log.Append(ctx, events.Event{
		TenantID: h.tenant, Type: projections.EventComplianceReportScheduleUpserted,
		Time: due.Add(-7 * 24 * time.Hour), SchemaVersion: 1,
		Data: []byte(`{"id":"` + scheduleID + `","framework":"soc2","name":"weekly pack","report_type":"framework_evidence_pack","interval_seconds":604800,"enabled":true,"delivery":"audit_export"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(h.store).Apply(ctx, seed); err != nil {
		t.Fatal(err)
	}
	schedule, err := h.store.GetComplianceReportSchedule(ctx, h.tenant, scheduleID)
	if err != nil {
		t.Fatal(err)
	}
	produceScheduledReport(t, h.srv, schedule)
	run, err := h.store.GetComplianceReportRunByDue(ctx, h.tenant, scheduleID, due)
	if err != nil {
		t.Fatal(err)
	}

	out := t.TempDir()
	setup, err := json.Marshal(map[string]string{"server": h.ts.URL, "token": token, "out": out,
		"certificateID": certificates[0].ID, "campaignID": campaign.ID, "reportRunID": run.ID})
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// #nosec G204 -- node from PATH runs the repository's own console test (CWE-78).
	console := exec.CommandContext(bounded, node, "node_modules/vitest/vitest.mjs", "run", "--maxWorkers=1",
		"--testTimeout=120000", "src/lib/signedDownloads.served.test.tsx")
	console.Dir = web
	console.Env = append(os.Environ(), "TRSTCTL_CONSOLE_DOWNLOADS="+string(setup))
	if output, err := console.CombinedOutput(); err != nil {
		t.Fatalf("the console's downloads failed: %v\n%s", err, output)
	}

	pinned := t.TempDir()
	status, jwks := secretsReq(t, h, http.MethodGet, "/api/v1/audit/verification-keys", token, nil)
	if status != http.StatusOK {
		t.Fatalf("verification keys: %d %s", status, jwks)
	}
	audit, report := filepath.Join(pinned, "audit.jwks.json"), filepath.Join(pinned, "report-key.der")
	for path, content := range map[string][]byte{audit: jwks, report: evidenceKey.Public().DER} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := func(file string) string { return filepath.Join(out, file) }
	for file, args := range map[string][]string{
		"soc2-evidence-pack.json":                          {"compliance", "evidence-pack", "verify", "--public-key", report, "--pack"},
		"audit-evidence.jws.json":                          {"audit", "verify", "--audit-jwks", audit, "--artifact"},
		"audit-evidence.part-001.json":                     {"audit", "verify", "--audit-jwks", audit, "--artifact"},
		"scheduled-report.json":                            {"compliance", "report-runs", "verify", "--public-key", report, "--report"},
		"assurance-record-" + certificates[0].ID + ".json": {"certificates", "verify-assurance-record", "--audit-jwks", audit, "--record"},
		"trstctl-cbom.cdx.json":                            {"cbom", "verify-cyclonedx", "--audit-jwks", audit, "--bom"},
		"trstctl-cbom-signed-export.json":                  {"cbom", "verify-cyclonedx", "--audit-jwks", audit, "--export"},
		"access-certification-" + campaign.ID + ".json":    {"access", "reviews", "verify-result", "--audit-jwks", audit, "--result"},
	} {
		var stdout, stderr bytes.Buffer
		if code := cli.Run(ctx, append(args, saved(file)), cli.Env{}, strings.NewReader(""), &stdout, &stderr); code != 0 {
			t.Errorf("%s does not verify (%d): %s%s", file, code, stdout.String(), stderr.String())
		}
	}
}
