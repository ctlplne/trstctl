// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto/jose"
)

func checkSignedCoverage(t *testing.T, h *servedHarness, tok string, pinned []byte, catalog cbom.ApplicationCatalog, review string, count int, state string) {
	t.Helper()
	path := estateURL + "/export?application_id=" + url.QueryEscape(catalog.ApplicationID) + "&review_id=" + url.QueryEscape(review)
	code, raw := secretsReq(t, h, http.MethodGet, path, tok, nil)
	var envelope struct {
		BOM       json.RawMessage `json:"bom"`
		Signature string          `json:"signed_bom"`
	}
	if code != 200 || json.Unmarshal(raw, &envelope) != nil {
		t.Fatalf("signed application coverage HTTP %d", code)
	}
	keys, err := jose.ParseJWKSet(pinned)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := keys.VerifyArtifact(envelope.Signature, jose.ArtifactCBOMCycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.VerifyJSF(envelope.BOM); err != nil {
		t.Fatal(err)
	}
	var doc cbom.CycloneDXBOM
	if json.Unmarshal(signed, &doc) != nil || len(doc.Components) != 4 {
		t.Fatalf("expected two certificates and their keys, got %d components", len(doc.Components))
	}
	original, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	run := func(archive, source []byte, expected int) {
		t.Helper()
		args := []string{"cbom", "verify-application"}
		for _, item := range []struct {
			name string
			data []byte
		}{{"export", archive}, {"audit-jwks", pinned}, {"catalog", source}} {
			file := filepath.Join(work, item.name+".json")
			if err := os.WriteFile(file, item.data, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--"+item.name, file)
		}
		var stdout, stderr bytes.Buffer
		exit := cli.Run(t.Context(), args, cli.Env{}, bytes.NewReader(nil), &stdout, &stderr)
		if exit != expected {
			t.Fatalf("checked application exit %d, want %d, %s", exit, expected, stderr.String())
		}
		if expected == 1 {
			if stdout.Len() != 0 {
				t.Fatal("unverified comparison was emitted")
			}
			return
		}
		var output struct {
			Review     string                 `json:"review_id"`
			Active     bool                   `json:"active_at_export"`
			Comparison cbom.CatalogComparison `json:"comparison"`
			Current    cbom.CatalogComparison `json:"rechecked"`
			Changes    []cbom.CatalogChange   `json:"catalog_changes"`
		}
		if json.Unmarshal(stdout.Bytes(), &output) != nil || output.Review != review || !output.Active || len(output.Changes) == 0 {
			t.Fatal("lost review or membership changes")
		}
		for _, result := range []cbom.CatalogComparison{output.Comparison, output.Current} {
			if result.State != state || result.TenantID != h.tenant || len(result.Services) != 1 || result.Services[0].ExpectedTargets != 3 || result.Services[0].VerifiedTargets != count {
				t.Fatalf("independent calculation disagrees at %d/3 %s", count, state)
			}
		}
	}
	want := 0
	if state == "open" {
		want = 3
	}
	run(raw, original, want)
	run(raw, append(original, '\n'), 1)
	modified := bytes.Replace(raw, []byte(review), []byte("modified-review"), 1)
	if bytes.Equal(raw, modified) {
		t.Fatal("review evidence missing")
	}
	run(modified, original, 1)
	t.Logf("signed application evidence %d/3 %s, original file and independent signature checks passed", count, state)
}

func checkIncompleteReport(t *testing.T, h *servedHarness, tok string, pin, source, before []byte, receipt servedCatalogReceipt, active bool) {
	t.Helper()
	code, raw := secretsReq(t, h, http.MethodGet, estateURL+"/export?application_id=commerce&review_id="+url.QueryEscape(receipt.ReviewID), tok, nil)
	if code != http.StatusOK {
		t.Fatalf("incomplete report HTTP %d", code)
	}
	dir := t.TempDir()
	write := func(name string, v []byte) string {
		t.Helper()
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, v, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	args := []string{"cbom", "verify-application", "--export", write("snapshot", raw), "--catalog", write("reviewed", source), "--audit-jwks", write("trusted", pin)}
	run := func(prior []byte, want int) {
		t.Helper()
		cmd := args
		if prior != nil {
			cmd = append(cmd, "--previous-catalog", write("previous", prior))
		}
		var stdout, stderr bytes.Buffer
		exit := cli.Run(t.Context(), cmd, cli.Env{}, bytes.NewReader(nil), &stdout, &stderr)
		if exit != want {
			t.Fatalf("offline verification exit %d want %d: %s", exit, want, stderr.String())
		}
		if want == 1 {
			if stdout.Len() != 0 {
				t.Fatal("invalid previous file produced a verdict")
			}
			return
		}
		var result struct {
			Review     string                 `json:"review_id"`
			Active     bool                   `json:"active_at_export"`
			Previous   string                 `json:"previous_review_id"`
			Checked    bool                   `json:"previous_file_verified"`
			Digest     string                 `json:"catalog_sha256"`
			Changes    []cbom.CatalogChange   `json:"catalog_changes"`
			Comparison cbom.CatalogComparison `json:"comparison"`
			Rechecked  cbom.CatalogComparison `json:"rechecked"`
		}
		if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Review != receipt.ReviewID || result.Digest != receipt.Digest || result.Active != active || result.Previous != receipt.Previous || result.Checked != (prior != nil) || len(result.Changes) != 3 {
			t.Fatal("export lost selected review, digest, active status or changes")
		}
		for _, c := range []cbom.CatalogComparison{result.Comparison, result.Rechecked} {
			if c.Expected == nil || *c.Expected != 2 || c.Covered != 0 || c.State != "open" || len(c.Gaps) != 2 || c.Gaps[0].Reason != "missing_identity" || c.Gaps[1].Reason != "identities_unknown" {
				t.Fatal("missing certificate or undeclared identities disappeared from the report")
			}
		}
	}
	run(nil, 3)
	if before != nil {
		run(before, 3)
	}
	run(source, 1)
}
