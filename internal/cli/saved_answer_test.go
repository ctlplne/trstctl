// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// A saved signed answer shows things beside its signature. Changing any one of them is found by
// the check that says "verified", not only a change inside the signed part.
func TestSavedAnswersAreCheckedAgainstWhatWasSigned(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, value any) string {
		t.Helper()
		data, ok := value.([]byte)
		if !ok {
			var err error
			if data, err = json.Marshal(value); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// refused runs a check over the answer as saved, expects it to pass, and then expects it to
	// fail for each change.
	refused := func(name string, saved map[string]any, check func(path string) int, changes map[string]func(map[string]any)) {
		t.Helper()
		if code := check(write(name+".json", saved)); code != 0 {
			t.Fatalf("%s: the unchanged file fails", name)
		}
		for change, apply := range changes {
			copied := map[string]any{}
			for key, value := range saved {
				copied[key] = value
			}
			apply(copied)
			if code := check(write(name+"-changed.json", copied)); code == 0 {
				t.Errorf("%s: a file with a changed %s is called verified", name, change)
			}
		}
		// Whoever opens the file reads the first of two copies of a field, the check the last.
		whole, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		for field := range saved {
			for _, spelling := range []string{field, strings.ToUpper(field[:1]) + field[1:]} {
				twice := append([]byte(`{"`+spelling+`":"forged",`), whole[1:]...)
				if code := check(write(name+"-twice.json", twice)); code == 0 {
					t.Errorf("%s: a file that begins with a forged %q is called verified", name, spelling)
				}
			}
		}
	}
	quiet := func(run func([]string) int, args ...string) func(string) int {
		return func(path string) int { return run(append([]string{args[0], path}, args[1:]...)) }
	}
	var sink bytes.Buffer

	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	pinned := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: signer.Public().DER}))
	signedEnvelope := func(manifest string) map[string]any {
		signature, err := crypto.SignMessage(signer, []byte(manifest))
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"manifest": json.RawMessage(manifest), "signature": signature}
	}
	refused("pack", map[string]any{
		"format": "trstctl.compliance.evidence-pack.v5", "framework": "soc2", "public_key_der": signer.Public().DER,
		"custody": map[string]any{"total": 6},
		"signed_export": signedEnvelope(`{"tenant_id":"t","framework":"soc2","generated_at":"2026-12-22T10:00:00Z",` +
			`"evidence_window":{"from":"2026-09-23T10:00:00Z","through":"2026-12-22T10:00:00Z"},"controls":[],"custody":{"total":6}}`),
	}, quiet(func(a []string) int { return runComplianceEvidencePackVerify(a, &sink, &sink) }, "--pack", "--public-key", pinned),
		map[string]func(map[string]any){
			"custody total": func(m map[string]any) { m["custody"] = map[string]any{"total": 9} },
			"framework":     func(m map[string]any) { m["framework"] = "soc3" },
			"field name":    func(m map[string]any) { m["custodz"] = m["custody"]; delete(m, "custody") },
		})

	report := signedEnvelope(`{"format":"trstctl.compliance.scheduled-report.v1","tenant_id":"t","schedule_id":"s","run_id":"r",` +
		`"due_at":"2026-12-22T10:00:00Z","generated_at":"2026-12-22T10:00:00Z","framework":"soc2","report_type":"evidence_pack","payload":{}}`)
	report["public_key_der"] = signer.Public().DER
	refused("report", report, quiet(func(a []string) int { return runComplianceReportRunVerify(a, &sink, &sink) }, "--report", "--public-key", pinned),
		map[string]func(map[string]any){"added field": func(m map[string]any) { m["summary"] = "all controls pass" }})

	audit, err := jose.GenerateRSASigningKey("saved-answers")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := audit.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys := write("jwks.json", []byte(jwks))
	sign := func(kind, payload string) string {
		compact, err := audit.SignArtifact(kind, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}
	pack := func(text string) (string, string) {
		var out bytes.Buffer
		zw := gzip.NewWriter(&out)
		_, _ = zw.Write([]byte(text))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(out.Bytes()), crypto.SHA256Hex(out.Bytes())
	}
	document, digest := pack(`{"left_out":["one note"]}`)
	refused("case", map[string]any{
		"format": "trstctl.pam-case-export/v1", "document": document, "left_out": []string{"one note"},
		"signed": sign(jose.ArtifactPAMCaseExport, `{"format":"trstctl.pam-case-export/v1","document_sha256":"`+digest+`","left_out":["one note"]}`),
	}, quiet(func(a []string) int { return runCaseVerifyExport(a, &sink, &sink) }, "--package", "--audit-jwks", keys),
		map[string]func(map[string]any){
			"left-out list": func(m map[string]any) { m["left_out"] = []string{"no note"} },
			"format":        func(m map[string]any) { m["format"] = "trstctl.pam-case-export/v2" },
		})

	result := `{"format":"x","campaign_id":"c","tenant_id":"t"}`
	for name, kind := range map[string]string{"campaigns": jose.ArtifactAccessCampaignResult, "reviews": jose.ArtifactPAMCertificationResult} {
		run := func(a []string) int { return runAccessCampaignVerify(a, &sink, &sink) }
		if name == "reviews" {
			run = func(a []string) int { return runAccessReviewVerifyResult(a, &sink, &sink) }
		}
		refused(name, map[string]any{"artifact": kind, "result": json.RawMessage(result), "signature": sign(kind, result)},
			quiet(run, "--result", "--audit-jwks", keys), map[string]func(map[string]any){
				"artifact name": func(m map[string]any) { m["artifact"] = "something else" },
				"added field":   func(m map[string]any) { m["note"] = "approved" },
			})
	}

	run := `{"kind":"ordered_rollout_record","tenant_id":"t","run":{"id":"run-7","step":"done"}}`
	refused("rollout", map[string]any{"record": json.RawMessage(run), "signature": sign(jose.ArtifactOrderedRolloutRecord, run)},
		quiet(func(a []string) int { return runOrderedRolloutRecordVerify(a, &sink, &sink) }, "--record", "--audit-jwks", keys),
		map[string]func(map[string]any){
			"record": func(m map[string]any) {
				m["record"] = json.RawMessage(strings.Replace(run, "done", "stopped", 1))
			},
			"added field": func(m map[string]any) { m["note"] = "approved" },
		})

	table, tableDigest := pack("forest,serial\n")
	refused("forests", map[string]any{
		"format": "trstctl.adcs-forests-evidence/v1", "table": table,
		"signed": sign(jose.ArtifactADCSForestsEvidence, `{"format":"trstctl.adcs-forests-evidence/v1","forests":[],"rows":0,"table_sha256":"`+tableDigest+`"}`),
	}, quiet(func(a []string) int { return runADCSForestsVerifyEvidence(a, &sink, &sink) }, "--package", "--audit-jwks", keys),
		map[string]func(map[string]any){
			"format":      func(m map[string]any) { m["format"] = "trstctl.adcs-forests-evidence/v2" },
			"added field": func(m map[string]any) { m["summary"] = "everything moved" },
		})

	bom := `{"specVersion":"1.6","serialNumber":"urn:uuid:1","components":[{"name":"a"}]}`
	refused("cbom", map[string]any{
		"spec_version": "1.6", "components": 1, "bom": json.RawMessage(bom), "bom_sha256": "sha256:" + crypto.SHA256Hex([]byte(bom)),
		"signed_bom": sign(jose.ArtifactCBOMCycloneDX, bom),
	}, func(path string) int {
		raw, err := os.ReadFile(path) // #nosec G304 -- the test's own temporary file (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jose.ParseJWKSet([]byte(jwks))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyCBOMExportBytes(raw, parsed); err != nil {
			return 1
		}
		return 0
	}, map[string]func(map[string]any){
		"component count": func(m map[string]any) { m["components"] = 2 },
		"digest":          func(m map[string]any) { m["bom_sha256"] = "sha256:00" },
	})
}
