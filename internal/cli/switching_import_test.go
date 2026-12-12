// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestSwitchingImportPreservesReviewedRetryKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "inventory.csv")
	if err := os.WriteFile(file, []byte("common_name,issuer\nservice.example.test,Example CA\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, envKey, flagKey, wantKey string
		wantStatus                     int
	}{
		{"preview", "configured-key", "review-only", "", http.StatusOK},
		{"apply", "configured-key", "", "configured-key", http.StatusCreated},
		{"apply", "configured-key", "reviewed-import", "reviewed-import", http.StatusCreated},
		{"apply", "", "", "", http.StatusCreated},
	} {
		t.Run(tc.mode+"/"+tc.envKey+"/"+tc.flagKey, func(t *testing.T) {
			var captured capture
			srv := mockServer(t, tc.wantStatus, "{}", &captured)
			env := cli.Env{Server: srv.URL, HTTPClient: srv.Client(), IdempotencyKey: tc.envKey}
			var args []string
			if tc.flagKey != "" {
				args = append(args, "--idempotency-key", tc.flagKey)
			}
			args = append(args, "switching", "import", tc.mode, "--file", file)
			if tc.mode == "apply" {
				args = append(args, "--digest", "reviewed-digest", "--name", "inventory")
			}
			code, _, stderr := run(t, args, env, "")
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			got := captured.Header.Get("Idempotency-Key")
			if tc.mode == "apply" && tc.wantKey == "" {
				if got == "" {
					t.Fatal("apply did not generate a key")
				}
			} else if got != tc.wantKey {
				t.Errorf("request key %q, want %q", got, tc.wantKey)
			}
		})
	}
}

func TestSwitchingImportChecksPublicInventoryBeforeSending(t *testing.T) {
	for _, test := range []struct{ fileBody, message string }{
		{"certificate_pem,notes\n,-----BEGIN ENCRYPTED PRIVATE KEY-----\n", "key"},
		{`{"count":1,"results":[{"type":"SSL_CERTIFICATE_TYPE_VIRTUALSERVICE","enckey_base64":"fixture-value"}]}`, "key"},
		{`{"count":1,"results":[{"type":"SSL_CERTIFICATE_TYPE_VIRTUALSERVICE","dynamic_params":[{"is_sensitive":true,"value":"fixture-value"}]}]}`, "parameters"},
	} {
		file := filepath.Join(t.TempDir(), "source")
		if err := os.WriteFile(file, []byte(test.fileBody), 0600); err != nil {
			t.Fatal(err)
		}
		var captured capture
		srv := mockServer(t, http.StatusOK, "{}", &captured)
		for _, mode := range []string{"preview", "apply"} {
			args := []string{"switching", "import", mode, "--file", file}
			if mode == "apply" {
				args = append(args, "--name", "public inventory", "--digest", "digest")
			}
			code, _, detail := run(t, args, cli.Env{Server: srv.URL, HTTPClient: srv.Client()}, "")
			if code != 2 || captured.Method != "" || !strings.Contains(detail, test.message) || strings.Contains(detail, "fixture-value") {
				t.Fatalf("%s did not reject locally: exit %d, http method %s", mode, code, captured.Method)
			}
		}
	}
}
