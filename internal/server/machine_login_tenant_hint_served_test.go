// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMachineLoginWithoutATenantSaysHowToGiveOne(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/secrets/login", strings.NewReader(`{"credential":"x","method":"token"}`)) // #nosec G704 -- the harness's own loopback httptest server (CWE-918)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "machine-login-no-tenant")
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body strings.Builder
	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		body.Write(buf[:n])
		if readErr != nil {
			break
		}
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d %s, want 400", resp.StatusCode, body.String())
	}
	for _, want := range []string{"X-Tenant-ID", "--tenant", "TRSTCTL_TENANT"} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("answer %q does not mention %s", body.String(), want)
		}
	}
}
