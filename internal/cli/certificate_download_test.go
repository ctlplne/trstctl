// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestCertificateGetRequestsOnlyTheSelectedPublicChain(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"id":"earlier-version","certificate_pem":"public fixture","public_chain_state":"chain"}`, &captured)
	env := cli.Env{Server: srv.URL, Tenant: "tenant-a", HTTPClient: srv.Client()}
	code, stdout, stderr := run(t, []string{"certificates", "get", "earlier-version", "--include_public_chain", "true"}, env, "")
	var result struct {
		PEM string `json:"certificate_pem"`
	}
	if code != 0 || stderr != "" || json.Unmarshal([]byte(stdout), &result) != nil || result.PEM != "public fixture" {
		t.Fatalf("certificate get exit=%d stderr=%q", code, stderr)
	}
	if captured.Method != http.MethodGet || captured.Path != "/api/v1/certificates/earlier-version" ||
		captured.Query != "include_public_chain=true" || len(captured.Body) != 0 {
		t.Fatalf("certificate get sent %s %s?%s", captured.Method, captured.Path, captured.Query)
	}
}
