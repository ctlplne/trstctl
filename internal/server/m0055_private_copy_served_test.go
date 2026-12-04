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

// stagingThirdPartyScanner also offers the private-copy authority a served
// runner has, and records the path the scan ran against.
type stagingThirdPartyScanner struct {
	*swappingThirdPartyScanner
	scanned chan string
}

func (s *stagingThirdPartyScanner) CopyLocalRegular(ctx context.Context, path, dst string, maxBytes int64) (int64, error) {
	return s.files.CopyLocalRegular(ctx, path, dst, maxBytes)
}

func (s *stagingThirdPartyScanner) ScanClone(ctx context.Context, path string) (secretscan.Report, error) {
	s.scanned <- path
	return s.Scan(ctx, path)
}

// M0055: a signed artifact is scanned from a private copy of the verified
// bytes, so a swap of the original during the scan changes nothing and the
// findings keep their signature_verified label for the content that was signed.
func TestM0055SignedArtifactIsScannedFromAPrivateCopy(t *testing.T) {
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
	scanner := &stagingThirdPartyScanner{
		swappingThirdPartyScanner: &swappingThirdPartyScanner{fakeThirdPartySecretScanner: &fakeThirdPartySecretScanner{called: make(chan string, 4), files: files}, artifact: artifact},
		scanned:                   make(chan string, 4),
	}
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
			if run.Status != "succeeded" && run.Status != "partial" {
				t.Fatalf("signed artifact run = %s (%s); want it to finish on the private copy", run.Status, run.Error)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatalf("run did not finish: %s", body)
		case <-time.After(50 * time.Millisecond):
		}
	}
	select {
	case scanned := <-scanner.scanned:
		if scanned == artifact || filepath.Base(scanned) != filepath.Base(artifact) {
			t.Fatalf("scan ran against %q; want a private copy of %q", scanned, artifact)
		}
	default:
		t.Fatal("the scan did not run against a private copy")
	}
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+receipt.RunID, tok, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"signature_verified":true`) {
		t.Fatalf("findings from the verified copy = %d %s; want signature_verified", code, body)
	}
}
