// SPDX-License-Identifier: BUSL-1.1
package cli_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestFirstCertificateFromPublicCSR(t *testing.T) {
	dir := t.TempDir()
	csrPath := filepath.Join(dir, "service.csr")
	keyPath := filepath.Join(dir, "service.key")
	code, _, message := run(t, []string{"certificates", "new-request", "--dns", "service.example.test", "--csr-out", csrPath, "--key-out", keyPath}, cli.Env{}, "")
	if code != 0 {
		t.Fatal(message)
	}
	csr, err := os.ReadFile(csrPath) // #nosec G304 -- test reads its own generated public request (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ command, path, key, input string }{
		{"transition-preview", "/preview", "", "-"},
		{"transition", "", "first-issuance", csrPath},
	} {
		t.Run(tc.command, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusOK, "{}", &got)
			args := []string{"identities", tc.command, "owned-identity", "--csr", tc.input}
			code, _, stderr := run(t, args, cli.Env{Server: srv.URL, HTTPClient: srv.Client(), IdempotencyKey: "first-issuance"}, string(csr))
			if code != 0 {
				t.Fatal(stderr)
			}
			var body map[string]string
			if err := json.Unmarshal(got.Body, &body); err != nil {
				t.Fatal(err)
			}
			if len(body) != 2 || body["to"] != "issued" || body["subject_csr_pem"] != string(csr) || got.Path != "/api/v1/identities/owned-identity/transitions"+tc.path || got.Header.Get("Idempotency-Key") != tc.key {
				t.Fatal("CLI sent a different issuance request or retry key")
			}
		})
	}
	for _, tc := range []struct {
		name  string
		args  []string
		input string
	}{
		{"private key", []string{"--csr", keyPath}, ""},
		{"mixed file", []string{"--csr", "-"}, string(csr) + "-----BEGIN PRIVATE KEY-----\n"},
		{"not a request", []string{"--csr", "-"}, "-----BEGIN CERTIFICATE REQUEST-----\nYWJj\n-----END CERTIFICATE REQUEST-----\n"},
		{"too large", []string{"--csr", "-"}, strings.Repeat("x", 65537)},
		{"duplicate CSR", []string{"--csr", keyPath, "--csr", csrPath}, ""},
		{"two inputs", []string{"--csr", csrPath, "-f", "-"}, "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusOK, "{}", &got)
			code, _, msg := run(t, append([]string{"identities", "transition", "owned-identity"}, tc.args...), cli.Env{Server: srv.URL, HTTPClient: srv.Client()}, tc.input)
			if code == 0 || got.Method != "" || strings.Contains(msg, "-----BEGIN") {
				t.Fatal("invalid input must be refused locally without printing it")
			}
		})
	}
}
