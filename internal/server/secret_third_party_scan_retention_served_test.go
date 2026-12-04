// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/secretscan"
)

type emptyRetentionScanner struct{ files *secretscan.GitleaksRunner }

func (emptyRetentionScanner) Scan(context.Context, string) (secretscan.Report, error) {
	return secretscan.Report{}, nil
}

func (s emptyRetentionScanner) ValidateLocalTarget(path string) error {
	return s.files.ValidateLocalTarget(path)
}
func (s emptyRetentionScanner) ReadLocalRegular(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	return s.files.ReadLocalRegular(ctx, path, maxBytes)
}
func (s emptyRetentionScanner) HashLocalRegular(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	return s.files.HashLocalRegular(ctx, path, maxBytes)
}
func (s emptyRetentionScanner) RemoveLocalRegular(path string) error {
	return s.files.RemoveLocalRegular(path)
}

func TestServedThirdPartySecretScanReportsCleanupWithNoFindings(t *testing.T) {
	root, tenantRoot, files := tenantSecretScanFixture(t)
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanner = emptyRetentionScanner{files: files}
		d.SecretScanRoots = []string{root}
	})
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write", "discovery:read")
	directory := filepath.Join(tenantRoot, "directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	artifact := writeSecretArtifact(t, tenantRoot, "export.jsonl", `{}`)
	missing := filepath.Join(tenantRoot, "missing-export.jsonl")
	for _, tc := range []struct{ name, path, result string }{
		{"removed", artifact, "artifact removed after scan"},
		{"directory-retained", directory, "artifact not removed after scan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans/third-party/slack/ingest", token, "cleanup-"+tc.name,
				map[string]any{"source": "fixture/" + tc.name, "artifact_path": tc.path, "delete_artifact_after_scan": true})
			var queued struct {
				RunID string `json:"run_id"`
			}
			if err := json.Unmarshal(body, &queued); status != http.StatusAccepted || err != nil || queued.RunID == "" {
				t.Fatalf("queue scan: HTTP %d, err=%v", status, err)
			}
			if err := h.srv.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			run, err := h.store.GetDiscoveryRun(t.Context(), h.tenant, queued.RunID)
			if err != nil || run.Status != "succeeded" || !strings.Contains(run.Error, "completed with no findings") ||
				!strings.Contains(run.Error, tc.result) || strings.Contains(run.Error, tc.path) {
				t.Fatalf("scan did not record the outcome and closed cleanup status: status=%s error=%q err=%v", run.Status, run.Error, err)
			}
		})
	}
	if status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans/third-party/slack/ingest", token, "cleanup-missing",
		map[string]any{"source": "fixture/missing", "artifact_path": missing, "delete_artifact_after_scan": true}); status != http.StatusBadRequest {
		t.Fatalf("missing artifact queued: HTTP %d", status)
	}
	if _, err := os.Stat(artifact); !os.IsNotExist(err) {
		t.Fatalf("removed artifact remains: %v", err)
	}
	if info, err := os.Stat(directory); err != nil || !info.IsDir() {
		t.Fatalf("cleanup changed the directory: %v", err)
	}
}

// Artifact retention is automated at both ends: an ingest can ask trstctl to
// remove the operator's export once the scan is terminal, and the redacted
// findings a third-party scan produced age out through the privacy retention
// worker under their own window, so a leaked-secret location does not live in
// the database forever.
func TestServedThirdPartySecretScanRetention(t *testing.T) {
	root, tenantRoot, files := tenantSecretScanFixture(t)
	artifact := writeSecretArtifact(t, tenantRoot, "slack/export.jsonl", `{"text":"xoxb-retention-fixture-value"}`+"\n") // #nosec G101 -- fabricated fixture (CWE-798)
	fake := &fakeThirdPartySecretScanner{called: make(chan string, 4), files: files}
	policy := privacy.DefaultRetentionPolicy()
	policy.ThirdPartyScanFindingsAfter = 24 * time.Hour
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanner = fake
		d.SecretScanRoots = []string{root}
		d.PrivacyRetentionEnabled = true
		d.PrivacyRetentionPolicy = policy
	})
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write", "discovery:read", "privacy:read", "privacy:write", "access:write")

	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans/third-party/slack/ingest", tok, "retention-1",
		map[string]any{"source": "acme/slack", "artifact_path": artifact, "delete_artifact_after_scan": true})
	if status != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", status, raw)
	}
	var receipt struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(raw, &receipt)
	deadline := time.After(5 * time.Second)
	for {
		h.srv.dispatchOnce(context.Background())
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/runs/"+receipt.RunID, tok, nil)
		if code != http.StatusOK {
			t.Fatalf("run: %d %s", code, body)
		}
		var run struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal(body, &run)
		if run.Status == "succeeded" {
			if !strings.Contains(run.Error, "artifact removed after scan") {
				t.Fatalf("run message does not record the artifact removal: %q", run.Error)
			}
			break
		}
		if run.Status == "partial" || run.Status == "failed" {
			t.Fatalf("run ended %s: %s", run.Status, run.Error)
		}
		select {
		case <-deadline:
			t.Fatalf("run did not finish: %s", body)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if _, err := os.Stat(artifact); !os.IsNotExist(err) {
		t.Fatalf("artifact still present after a scan that asked for removal: %v", err)
	}

	findings := func() string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+receipt.RunID, tok, nil)
		if code != http.StatusOK {
			t.Fatalf("findings: %d %s", code, body)
		}
		return string(body)
	}
	deadline = time.After(5 * time.Second)
	for !strings.Contains(findings(), `"leaked_secret"`) {
		select {
		case <-deadline:
			t.Fatalf("no leaked_secret finding projected: %s", findings())
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Fresh findings survive a retention pass; findings older than the window go.
	if _, err := h.srv.RunPrivacyRetentionOnce(context.Background()); err != nil {
		t.Fatalf("retention (fresh): %v", err)
	}
	if !strings.Contains(findings(), `"leaked_secret"`) {
		t.Fatal("retention removed a finding inside its window")
	}
	if _, err := h.store.SystemPool().Exec(context.Background(),
		`UPDATE discovery_findings SET discovered_at = now() - interval '3 days' WHERE tenant_id = $1 AND run_id = $2`,
		h.tenant, receipt.RunID); err != nil {
		t.Fatalf("backdate findings: %v", err)
	}
	if _, err := h.srv.RunPrivacyRetentionOnce(context.Background()); err != nil {
		t.Fatalf("retention (aged): %v", err)
	}
	if body := findings(); strings.Contains(body, `"leaked_secret"`) {
		t.Fatalf("aged third-party findings survived retention: %s", body)
	}
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/privacy/retention-runs?limit=10", tok, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"third_party_scan_findings":1`) || !strings.Contains(string(body), `"third_party_scan_findings_before"`) {
		t.Fatalf("retention evidence lacks the third-party finding count/cutoff: %d %s", code, body)
	}
}
