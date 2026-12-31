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

func TestServedSecretScanRejectsOldVersionAndRecoversAfterProvisioning(t *testing.T) {
	root, tenantRoot, _ := tenantSecretScanFixture(t)
	bin := filepath.Join(t.TempDir(), "scanner")
	marker := filepath.Join(t.TempDir(), "input-scan-ran")
	writeVersion := func(version string) {
		t.Helper()
		quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
		script := "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = version ]; then\nprintf '%s\\n' " + quote(version) + "\nexit 0\nfi\n" +
			"printf ran > " + quote(marker) + "\nwhile [ \"$#\" -gt 0 ]; do\n" +
			"if [ \"$1\" = --report-path ]; then shift; printf '[]\\n' > \"$1\"; exit 0; fi\nshift\ndone\nexit 2\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- isolated executable scanner contract fixture (CWE-276)
			t.Fatal(err)
		}
	}
	writeVersion("8.27.2")
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanGitleaksBin = bin
		d.SecretScanRoots = []string{root}
		d.SecretScanner = nil
	})
	token := seedScopedToken(t, h.store, h.tenant, "secrets:write", "discovery:read")
	request := map[string]string{"path": tenantRoot}
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans", token, "scanner-provision-retry", request)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("old scanner status=%d, want503", status)
	}
	for _, want := range []string{secretscan.GitleaksPinnedVersion, "checksum-verified", "tools/gitleaks/install.sh"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("503 operator instruction misses %q", want)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("old scanner read the input: %v", err)
	}
	for _, kind := range []string{"discovery.run.completed", "discovery.finding.recorded"} {
		if h.hasEvent(t, kind) {
			t.Errorf("refused scanner recorded %s", kind)
		}
	}
	writeVersion(strings.TrimPrefix(secretscan.GitleaksPinnedVersion, "v"))
	status, _ = secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/scans", token, "scanner-provision-retry", request)
	if status != http.StatusCreated {
		t.Fatalf("reprovisioned scanner retry status=%d, want201", status)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("reprovisioned input scan did not run: %v", err)
	}
	if !h.hasEvent(t, "discovery.run.completed") {
		t.Fatal("successful retry has no completion event")
	}
}
