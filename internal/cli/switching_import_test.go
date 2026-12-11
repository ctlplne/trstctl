// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"os"
	"path/filepath"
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
