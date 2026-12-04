// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/secretscan"
)

// swappingThirdPartyScanner replaces the artifact while the scan runs, as a
// writer of the drop directory could after the signature was verified.
type swappingThirdPartyScanner struct {
	*fakeThirdPartySecretScanner
	artifact string
}

func (s *swappingThirdPartyScanner) Scan(ctx context.Context, path string) (secretscan.Report, error) {
	report, err := s.fakeThirdPartySecretScanner.Scan(ctx, path)
	if werr := os.WriteFile(s.artifact, []byte("CI_JOB_TOKEN=swapped-after-verification\n"), 0o600); werr != nil { // #nosec G703 -- test-owned temp path
		return report, werr
	}
	return report, err
}

// M0055: content that changed after its signature was verified is not recorded
// as signature_verified findings; the run fails instead.
func TestM0055ArtifactSwappedDuringScanFailsTheRun(t *testing.T) {
	root, tenantRoot, files := tenantSecretScanFixture(t)
	artifact := writeSecretArtifact(t, tenantRoot, "cicd-log/build.log", "CI_JOB_TOKEN=xoxb-signed-fixture-value\n") // #nosec G101 -- fabricated fixture (CWE-798)
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	content, err := os.ReadFile(artifact) // #nosec G304 -- test reads its own tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignMessage(signer, content)
	if err != nil {
		t.Fatal(err)
	}
	signaturePath := filepath.Join(tenantRoot, "cicd-log", "build.log.sig")
	if err := os.WriteFile(signaturePath, []byte(base64.StdEncoding.EncodeToString(sig)), 0o600); err != nil { // #nosec G703 -- test-owned temp path
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: signer.Public().DER}))
	scanner := &swappingThirdPartyScanner{fakeThirdPartySecretScanner: &fakeThirdPartySecretScanner{called: make(chan string, 4), files: files}, artifact: artifact}
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanner = scanner
		d.SecretScanRoots = []string{root}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write", "discovery:read")
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans/third-party/cicd_log/ingest", tok, "m0055-swap", map[string]any{
		"source": "acme/ci", "artifact_path": artifact, "signature_path": signaturePath, "signer_public_key_pem": pubPEM, "require_signature": true})
	if status != http.StatusAccepted {
		t.Fatalf("ingest = %d %s", status, raw)
	}
	var receipt struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(raw, &receipt)
	deadline := time.After(10 * time.Second)
	for {
		h.srv.dispatchOnce(context.Background())
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+receipt.RunID, tok, nil)
		var run struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal(body, &run)
		if code == http.StatusOK && (run.Status == "succeeded" || run.Status == "partial" || run.Status == "failed") {
			if run.Status != "failed" {
				t.Fatalf("swapped artifact run = %s (%s); want failed", run.Status, run.Error)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatalf("run did not finish: %s", body)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if code, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+receipt.RunID, tok, nil); code == http.StatusOK && strings.Contains(string(body), "signature_verified") {
		t.Fatalf("a swapped artifact produced signed findings: %s", body)
	}
}
