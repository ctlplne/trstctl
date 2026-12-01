// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/secretscan"
)

func tenantSecretScanFixture(t *testing.T) (string, string, *secretscan.GitleaksRunner) {
	t.Helper()
	root := t.TempDir()
	tenantRoot := filepath.Join(root, servedTestTenant)
	if err := os.Mkdir(tenantRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := secretscan.NewServedGitleaksRunner("", []string{root}).ForTenant(servedTestTenant)
	if err != nil {
		t.Fatal(err)
	}
	return root, tenantRoot, files
}

func TestServedSecretScanRootsStayWithinTenant(t *testing.T) {
	root := t.TempDir()
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	for _, tenant := range []string{servedTestTenant, otherTenant} {
		if err := os.Mkdir(filepath.Join(root, tenant), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	knownPath := filepath.Join(root, servedTestTenant, "export.txt")
	if err := os.WriteFile(knownPath, []byte("fixture metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(root, otherTenant, "export.txt")
	if err := os.WriteFile(otherPath, []byte("fixture metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanGitleaksBin = requireGitleaksBinary(t)
		d.SecretScanRoots = []string{root}
	})
	token := seedScopedToken(t, h.store, h.tenant, "secrets:write")
	for _, tc := range []struct {
		path string
		want int
	}{
		{knownPath, http.StatusOK},
		{otherPath, http.StatusBadRequest},
	} {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans/preview", token, "", map[string]any{"path": tc.path})
		if status != tc.want {
			t.Fatalf("preview %q status=%d body=%s; want %d", tc.path, status, body, tc.want)
		}
		if status == http.StatusBadRequest && strings.Contains(string(body), otherPath) {
			t.Fatal("refused path was reflected in the response")
		}
	}
	for _, check := range []struct {
		name, route string
		body        map[string]any
	}{
		{"execution", "/api/v1/secrets/scans", map[string]any{"path": otherPath}},
		{"repository checkout", "/api/v1/secrets/scans/repositories/github/webhook", map[string]any{"repository": "fixture/other", "checkout_path": filepath.Dir(otherPath)}},
		{"third-party artifact", "/api/v1/secrets/scans/third-party/slack/ingest", map[string]any{"source": "fixture/other", "artifact_path": otherPath}},
		{"third-party signature", "/api/v1/secrets/scans/third-party/slack/ingest", map[string]any{"source": "fixture/signature", "artifact_path": knownPath, "signature_path": otherPath}},
	} {
		t.Run(check.name, func(t *testing.T) {
			status, body := secretsReqKey(t, h, http.MethodPost, check.route, token, "tenant-roots-"+check.name, check.body)
			if status != http.StatusBadRequest || strings.Contains(string(body), otherPath) {
				t.Fatalf("request status=%d body=%s; want a closed path refusal", status, body)
			}
		})
	}
	if h.hasEvent(t, "discovery.run.queued") || h.hasEvent(t, "discovery.finding.recorded") {
		t.Fatal("refused local scan path queued a run or finding")
	}
	if _, err := os.Stat(otherPath); err != nil {
		t.Fatalf("another tenant's file changed: %v", err)
	}
}
